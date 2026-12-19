import argparse
import json
import re
import time
from datetime import datetime, timedelta, timezone

import httpx

from app.config import settings
from app.db import pool

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000
MAX_WINDOW_DAYS = 119

UPSERT_CVE_SQL = """
INSERT INTO cves (
    cve_id,
    published_at,
    last_modified_at,
    cvss_score,
    cvss_version,
    cvss_vector,
    severity,
    description,
    references_json,
    updated_at
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, NOW())
ON CONFLICT (cve_id) DO UPDATE SET
    published_at = COALESCE(EXCLUDED.published_at, cves.published_at),
    last_modified_at = COALESCE(EXCLUDED.last_modified_at, cves.last_modified_at),
    cvss_score = COALESCE(EXCLUDED.cvss_score, cves.cvss_score),
    cvss_version = COALESCE(EXCLUDED.cvss_version, cves.cvss_version),
    cvss_vector = COALESCE(EXCLUDED.cvss_vector, cves.cvss_vector),
    severity = COALESCE(EXCLUDED.severity, cves.severity),
    description = CASE
        WHEN EXCLUDED.description <> '' THEN EXCLUDED.description
        ELSE cves.description
    END,
    references_json = CASE
        WHEN jsonb_array_length(EXCLUDED.references_json) > 0 THEN EXCLUDED.references_json
        ELSE cves.references_json
    END,
    embedding = CASE
        WHEN EXCLUDED.description <> '' AND EXCLUDED.description IS DISTINCT FROM cves.description
        THEN NULL
        ELSE cves.embedding
    END,
    updated_at = NOW();
"""

INSERT_AFFECTED_SQL = """
INSERT INTO cve_affected_products (
    cve_id,
    vendor,
    product,
    cpe_criteria,
    version_exact,
    version_start_inc,
    version_start_exc,
    version_end_inc,
    version_end_exc
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING;
"""


def _format_nvd_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _extract_english_description(cve: dict) -> str:
    descs = cve.get("descriptions") or []
    for item in descs:
        if item.get("lang") == "en" and item.get("value"):
            return item["value"].strip()
    return descs[0].get("value", "").strip() if descs else ""


def _extract_cvss(cve: dict) -> tuple[float | None, str | None, str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key)
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = chosen.get("cvssData") or {}
        score = data.get("baseScore")
        version = data.get("version")
        vector = data.get("vectorString")
        severity = data.get("baseSeverity") or chosen.get("baseSeverity")
        return score, version, vector, severity
    return None, None, None, None


def _extract_references(cve: dict) -> list[dict]:
    refs = []
    for ref in cve.get("references") or []:
        url = (ref.get("url") or "").strip()
        if not url:
            continue
        refs.append({"url": url, "tags": ref.get("tags") or []})
    return refs[:20]


def _parse_cpe_products(cve_id: str, cve: dict) -> list[tuple]:
    rows: list[tuple] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable", False):
                    continue
                criteria = (match.get("criteria") or "").strip()
                parts = re.split(r"(?<!\\):", criteria)
                if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
                    continue

                vendor = parts[3].lower().strip()
                product = parts[4].lower().strip()
                raw_ver = parts[5].strip()
                if not vendor or not product or vendor in ("*", "-") or product in ("*", "-"):
                    continue

                v_exact = None if raw_ver in ("*", "-", "") else raw_ver
                rows.append(
                    (
                        cve_id,
                        vendor,
                        product,
                        criteria,
                        v_exact,
                        match.get("versionStartIncluding"),
                        match.get("versionStartExcluding"),
                        match.get("versionEndIncluding"),
                        match.get("versionEndExcluding"),
                    )
                )
    return rows


def _request_with_retry(
    client: httpx.Client, params: dict, max_retries: int = 4
) -> dict:
    for attempt in range(max_retries):
        resp = client.get(NVD_API_URL, params=params)
        if resp.status_code == 200:
            return resp.json()
        if resp.status_code in (429, 500, 502, 503, 504):
            wait = min(30.0, 2.0 * (2**attempt))
            print(f"[NVD] HTTP {resp.status_code}, {wait:.1f}s sonra tekrar deneniyor...")
            time.sleep(wait)
            continue
        resp.raise_for_status()
    raise RuntimeError(f"NVD isteği {max_retries} denemede başarısız oldu: {params}")


def sync_nvd_recent(days: int = 30) -> dict[str, int]:
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(days=days)

    headers = {"User-Agent": "cti-rag/0.1"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
        sleep_sec = 0.7
    else:
        print("[NVD] Uyarı: NVD_API_KEY tanımlı değil, düşük hız limitiyle (6.2s/istek) devam ediliyor.")
        sleep_sec = 6.2

    total_cves_processed = 0
    total_products_processed = 0

    with httpx.Client(timeout=60.0, headers=headers) as client:
        win_start = start_dt
        while win_start < end_dt:
            win_end = min(win_start + timedelta(days=MAX_WINDOW_DAYS), end_dt)
            start_index = 0

            while True:
                params = {
                    "pubStartDate": _format_nvd_ts(win_start),
                    "pubEndDate": _format_nvd_ts(win_end),
                    "startIndex": start_index,
                    "resultsPerPage": RESULTS_PER_PAGE,
                }
                payload = _request_with_retry(client, params)
                vulns = payload.get("vulnerabilities") or []
                total_results = int(payload.get("totalResults") or 0)

                cve_rows: list[tuple] = []
                product_rows: list[tuple] = []

                for item in vulns:
                    cve = item.get("cve") or {}
                    cve_id = (cve.get("id") or "").strip()
                    if not cve_id or cve.get("vulnStatus") == "Rejected":
                        continue

                    score, version, vector, severity = _extract_cvss(cve)
                    cve_rows.append(
                        (
                            cve_id,
                            _parse_iso_dt(cve.get("published")),
                            _parse_iso_dt(cve.get("lastModified")),
                            score,
                            version,
                            vector,
                            severity,
                            _extract_english_description(cve),
                            json.dumps(_extract_references(cve)),
                        )
                    )
                    product_rows.extend(_parse_cpe_products(cve_id, cve))

                with pool.connection() as conn:
                    with conn.cursor() as cur:
                        if cve_rows:
                            cur.executemany(UPSERT_CVE_SQL, cve_rows)
                        if product_rows:
                            cur.executemany(INSERT_AFFECTED_SQL, product_rows)

                total_cves_processed += len(cve_rows)
                total_products_processed += len(product_rows)
                print(
                    f"[NVD] Pencere {win_start.date()}..{win_end.date()} | "
                    f"sayfa {start_index + len(vulns)}/{total_results} "
                    f"(+{len(cve_rows)} CVE, +{len(product_rows)} CPE)"
                )

                start_index += len(vulns)
                if start_index >= total_results or not vulns:
                    break
                time.sleep(sleep_sec)

            win_start = win_end
            if win_start < end_dt:
                time.sleep(sleep_sec)

    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM cves;")
            total_cves_db = cur.fetchone()[0]
            cur.execute("SELECT count(*) FROM cve_affected_products;")
            total_products_db = cur.fetchone()[0]

    return {
        "cves_processed": total_cves_processed,
        "products_processed": total_products_processed,
        "total_cves_in_db": total_cves_db,
        "total_products_in_db": total_products_db,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NVD API v2.0 CVE senkronizasyonu")
    parser.add_argument("--days", type=int, default=30, help="Kaç günlük CVE çekileceği")
    args = parser.parse_args()

    pool.open(wait=True)
    try:
        res = sync_nvd_recent(days=args.days)
        print(
            f"NVD SYNC OK | cves_processed={res['cves_processed']} "
            f"| products_processed={res['products_processed']} "
            f"| total_cves_in_db={res['total_cves_in_db']} "
            f"| total_products_in_db={res['total_products_in_db']}"
        )
    finally:
        pool.close()
