from datetime import date

import httpx

from app.db import pool

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

UPSERT_KEV_SQL = """
INSERT INTO cves (
    cve_id,
    description,
    is_kev,
    kev_date_added,
    kev_due_date,
    kev_ransomware_use,
    updated_at
)
VALUES (%s, %s, TRUE, %s, %s, %s, NOW())
ON CONFLICT (cve_id) DO UPDATE SET
    description = CASE
        WHEN cves.description = '' THEN EXCLUDED.description
        ELSE cves.description
    END,
    is_kev = TRUE,
    kev_date_added = EXCLUDED.kev_date_added,
    kev_due_date = EXCLUDED.kev_due_date,
    kev_ransomware_use = EXCLUDED.kev_ransomware_use,
    updated_at = NOW();
"""


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def fetch_kev_catalog() -> tuple[str, list[dict]]:
    headers = {"User-Agent": "cti-rag/0.1"}
    with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
        resp = client.get(CISA_KEV_URL)
        resp.raise_for_status()
        payload = resp.json()
    return payload.get("catalogVersion", "unknown"), payload.get("vulnerabilities", [])


def sync_cisa_kev() -> dict[str, int | str]:
    catalog_version, vulns = fetch_kev_catalog()

    rows: list[tuple] = []
    for item in vulns:
        cve_id = (item.get("cveID") or "").strip()
        if not cve_id:
            continue
        description = (
            item.get("shortDescription") or item.get("vulnerabilityName") or ""
        ).strip()
        rows.append(
            (
                cve_id,
                description,
                _parse_date(item.get("dateAdded")),
                _parse_date(item.get("dueDate")),
                (item.get("knownRansomwareCampaignUse") or "Unknown").strip(),
            )
        )

    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(UPSERT_KEV_SQL, rows)
            cur.execute("SELECT count(*) FROM cves WHERE is_kev = TRUE;")
            total_kev = cur.fetchone()[0]

    return {
        "catalog_version": catalog_version,
        "processed": len(rows),
        "total_kev_in_db": total_kev,
    }


if __name__ == "__main__":
    pool.open(wait=True)
    try:
        result = sync_cisa_kev()
        print(
            f"CISA KEV OK | version={result['catalog_version']} "
            f"| processed={result['processed']} "
            f"| total_kev_in_db={result['total_kev_in_db']}"
        )
    finally:
        pool.close()
