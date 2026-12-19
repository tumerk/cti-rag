import argparse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime

from pgvector import Vector
from psycopg.rows import dict_row

from app.db import pool
from app.ingestion.embedder import embed_query
from app.retrieval.version_matcher import (
    MatchStatus,
    VersionRule,
    evaluate_asset_against_rules,
)


@dataclass
class SearchFilters:
    semantic_query: str = ""
    product_terms: list[str] = field(default_factory=list)
    environment: str | None = None
    only_my_assets: bool = True
    min_cvss: float | None = None
    days: int | None = None
    kev_only: bool = False
    cve_id: str | None = None
    limit: int = 10


@dataclass
class AssetMatch:
    asset_id: int
    name: str
    vendor: str
    product: str
    version: str
    environment: str
    status: MatchStatus


@dataclass
class SearchResult:
    cve_id: str
    published_at: datetime | None
    cvss_score: float | None
    cvss_version: str | None
    cvss_vector: str | None
    severity: str | None
    description: str
    is_kev: bool
    kev_date_added: date | None
    kev_due_date: date | None
    kev_ransomware_use: str | None
    references: list[dict]
    rrf_score: float
    vec_rank: int | None
    fts_rank: int | None
    asset_matches: list[AssetMatch] = field(default_factory=list)


def _load_matching_assets(
    cur, product_terms: list[str], environment: str | None
) -> list[dict]:
    clauses: list[str] = []
    params: list = []

    if environment:
        clauses.append("LOWER(environment) = LOWER(%s)")
        params.append(environment.strip())

    if product_terms:
        patterns = [f"%{t.strip()}%" for t in product_terms if t.strip()]
        if patterns:
            clauses.append(
                "(name ILIKE ANY(%s) OR vendor ILIKE ANY(%s) OR product ILIKE ANY(%s))"
            )
            params.extend([patterns, patterns, patterns])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cur.execute(
        f"""
        SELECT id, name, vendor, product, version, environment
        FROM assets
        {where_sql}
        ORDER BY id;
        """,
        params,
    )
    return cur.fetchall()


def _attach_asset_matches(
    cur, cve_ids: list[str], assets: list[dict]
) -> dict[str, list[AssetMatch]]:
    if not cve_ids or not assets:
        return {}

    pairs = sorted({(a["vendor"], a["product"]) for a in assets})
    vendors = [p[0] for p in pairs]
    products = [p[1] for p in pairs]

    cur.execute(
        """
        SELECT
            cap.cve_id,
            cap.vendor,
            cap.product,
            cap.version_exact,
            cap.version_start_inc,
            cap.version_start_exc,
            cap.version_end_inc,
            cap.version_end_exc
        FROM cve_affected_products cap
        JOIN unnest(%s::text[], %s::text[]) AS target(vendor, product)
          ON cap.vendor = target.vendor AND cap.product = target.product
        WHERE cap.cve_id = ANY(%s);
        """,
        (vendors, products, cve_ids),
    )

    rules_by_cve_vp: dict[tuple[str, str, str], list[VersionRule]] = defaultdict(list)
    for row in cur.fetchall():
        key = (row["cve_id"], row["vendor"], row["product"])
        rules_by_cve_vp[key].append(
            VersionRule(
                version_exact=row["version_exact"],
                version_start_inc=row["version_start_inc"],
                version_start_exc=row["version_start_exc"],
                version_end_inc=row["version_end_inc"],
                version_end_exc=row["version_end_exc"],
            )
        )

    matches_by_cve: dict[str, list[AssetMatch]] = defaultdict(list)
    for cve_id in cve_ids:
        for asset in assets:
            rules = rules_by_cve_vp.get((cve_id, asset["vendor"], asset["product"]))
            if not rules:
                continue
            status = evaluate_asset_against_rules(asset["version"], rules)
            if status in ("confirmed", "manual_review"):
                matches_by_cve[cve_id].append(
                    AssetMatch(
                        asset_id=asset["id"],
                        name=asset["name"],
                        vendor=asset["vendor"],
                        product=asset["product"],
                        version=asset["version"],
                        environment=asset["environment"],
                        status=status,
                    )
                )

    return matches_by_cve


def hybrid_search(filters: SearchFilters) -> list[SearchResult]:
    with pool.connection() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            selected_assets = _load_matching_assets(
                cur, filters.product_terms, filters.environment
            )
            if filters.only_my_assets and not selected_assets:
                return []

            where_clauses: list[str] = ["TRUE"]
            where_params: list = []

            if filters.cve_id:
                where_clauses.append("UPPER(c.cve_id) = UPPER(%s)")
                where_params.append(filters.cve_id.strip())

            if filters.kev_only:
                where_clauses.append("c.is_kev = TRUE")

            if filters.min_cvss is not None:
                where_clauses.append("c.cvss_score >= %s")
                where_params.append(filters.min_cvss)

            if filters.days is not None:
                where_clauses.append("c.published_at >= NOW() - (%s * INTERVAL '1 day')")
                where_params.append(filters.days)

            if filters.only_my_assets:
                pairs = sorted({(a["vendor"], a["product"]) for a in selected_assets})
                where_clauses.append(
                    """
                    EXISTS (
                        SELECT 1
                        FROM cve_affected_products cap
                        JOIN unnest(%s::text[], %s::text[]) AS target(vendor, product)
                          ON cap.vendor = target.vendor AND cap.product = target.product
                        WHERE cap.cve_id = c.cve_id
                    )
                    """
                )
                where_params.extend([[p[0] for p in pairs], [p[1] for p in pairs]])
            elif filters.product_terms:
                patterns = [f"%{t.strip()}%" for t in filters.product_terms if t.strip()]
                if patterns:
                    where_clauses.append(
                        """
                        (
                            EXISTS (
                                SELECT 1 FROM cve_affected_products cap
                                WHERE cap.cve_id = c.cve_id
                                  AND (cap.vendor ILIKE ANY(%s) OR cap.product ILIKE ANY(%s))
                            )
                            OR c.description ILIKE ANY(%s)
                        )
                        """
                    )
                    where_params.extend([patterns, patterns, patterns])

            where_sql = " AND ".join(where_clauses)
            fetch_limit = filters.limit * 4 if filters.only_my_assets else filters.limit
            query_text = filters.semantic_query.strip()

            if query_text and not filters.cve_id:
                query_vec = Vector(embed_query(query_text))
                candidate_pool = max(100, fetch_limit * 3)
                sql = f"""
                WITH qvec AS (
                    SELECT %s::vector AS v
                ),
                tsq AS (
                    SELECT websearch_to_tsquery('english', %s) AS q
                ),
                filtered AS (
                    SELECT c.cve_id, c.embedding, c.search_tsv
                    FROM cves c
                    WHERE {where_sql}
                ),
                vec_rank AS (
                    SELECT
                        f.cve_id,
                        ROW_NUMBER() OVER (ORDER BY f.embedding <=> qvec.v) AS rn
                    FROM filtered f, qvec
                    WHERE f.embedding IS NOT NULL
                    ORDER BY f.embedding <=> qvec.v
                    LIMIT %s
                ),
                fts_rank AS (
                    SELECT
                        f.cve_id,
                        ROW_NUMBER() OVER (ORDER BY ts_rank_cd(f.search_tsv, tsq.q) DESC) AS rn
                    FROM filtered f, tsq
                    WHERE f.search_tsv @@ tsq.q
                    ORDER BY ts_rank_cd(f.search_tsv, tsq.q) DESC
                    LIMIT %s
                ),
                fused AS (
                    SELECT
                        COALESCE(v.cve_id, f.cve_id) AS cve_id,
                        (COALESCE(1.0 / (60.0 + v.rn), 0.0) + COALESCE(1.0 / (60.0 + f.rn), 0.0)) AS rrf_score,
                        v.rn AS vec_rank,
                        f.rn AS fts_rank
                    FROM vec_rank v
                    FULL OUTER JOIN fts_rank f ON v.cve_id = f.cve_id
                )
                SELECT
                    c.cve_id,
                    c.published_at,
                    c.cvss_score,
                    c.cvss_version,
                    c.cvss_vector,
                    c.severity,
                    c.description,
                    c.is_kev,
                    c.kev_date_added,
                    c.kev_due_date,
                    c.kev_ransomware_use,
                    c.references_json,
                    fused.rrf_score,
                    fused.vec_rank,
                    fused.fts_rank
                FROM fused
                JOIN cves c ON c.cve_id = fused.cve_id
                ORDER BY fused.rrf_score DESC, c.is_kev DESC, c.cvss_score DESC NULLS LAST
                LIMIT %s;
                """
                params = [query_vec, query_text, *where_params, candidate_pool, candidate_pool, fetch_limit]
            else:
                sql = f"""
                SELECT
                    c.cve_id,
                    c.published_at,
                    c.cvss_score,
                    c.cvss_version,
                    c.cvss_vector,
                    c.severity,
                    c.description,
                    c.is_kev,
                    c.kev_date_added,
                    c.kev_due_date,
                    c.kev_ransomware_use,
                    c.references_json,
                    0.0::float AS rrf_score,
                    NULL::int AS vec_rank,
                    NULL::int AS fts_rank
                FROM cves c
                WHERE {where_sql}
                ORDER BY c.is_kev DESC, c.cvss_score DESC NULLS LAST, c.published_at DESC NULLS LAST
                LIMIT %s;
                """
                params = [*where_params, fetch_limit]

            cur.execute(sql, params)
            rows = cur.fetchall()
            if not rows:
                return []

            cve_ids = [r["cve_id"] for r in rows]
            matches_by_cve = _attach_asset_matches(cur, cve_ids, selected_assets)

            results: list[SearchResult] = []
            for r in rows:
                asset_matches = matches_by_cve.get(r["cve_id"], [])
                if filters.only_my_assets and not asset_matches:
                    continue

                results.append(
                    SearchResult(
                        cve_id=r["cve_id"],
                        published_at=r["published_at"],
                        cvss_score=float(r["cvss_score"]) if r["cvss_score"] is not None else None,
                        cvss_version=r["cvss_version"],
                        cvss_vector=r["cvss_vector"],
                        severity=r["severity"],
                        description=r["description"],
                        is_kev=r["is_kev"],
                        kev_date_added=r["kev_date_added"],
                        kev_due_date=r["kev_due_date"],
                        kev_ransomware_use=r["kev_ransomware_use"],
                        references=r["references_json"] or [],
                        rrf_score=float(r["rrf_score"]),
                        vec_rank=r["vec_rank"],
                        fts_rank=r["fts_rank"],
                        asset_matches=asset_matches,
                    )
                )
                if len(results) >= filters.limit:
                    break

            return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CTI-RAG hibrit arama CLI testi")
    parser.add_argument("--query", type=str, default="remote code execution")
    parser.add_argument("--product", action="append", default=[])
    parser.add_argument("--all-cves", action="store_true", help="Varlık filtresini kapat")
    parser.add_argument("--kev", action="store_true")
    parser.add_argument("--min-cvss", type=float, default=None)
    parser.add_argument("--days", type=int, default=None)
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    pool.open(wait=True)
    try:
        hits = hybrid_search(
            SearchFilters(
                semantic_query=args.query,
                product_terms=args.product,
                only_my_assets=not args.all_cves,
                kev_only=args.kev,
                min_cvss=args.min_cvss,
                days=args.days,
                limit=args.limit,
            )
        )
        print(f"HYBRID SEARCH OK | hits={len(hits)}")
        for h in hits:
            assets_str = ", ".join(
                f"{m.name} ({m.version} [{m.status}])" for m in h.asset_matches
            ) or "-"
            print(
                f"- {h.cve_id} | score={h.cvss_score} | kev={h.is_kev} "
                f"| rrf={h.rrf_score:.4f} (vec={h.vec_rank}, fts={h.fts_rank}) "
                f"| assets={assets_str}"
            )
            print(f"  {h.description[:140]}...")
    finally:
        pool.close()
