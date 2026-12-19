import argparse
import json
import time

import httpx

from app.config import settings
from app.db import pool
from app.ingestion.nvd_client import (
    INSERT_AFFECTED_SQL,
    NVD_API_URL,
    RESULTS_PER_PAGE,
    UPSERT_CVE_SQL,
    _extract_cvss,
    _extract_english_description,
    _extract_references,
    _parse_cpe_products,
    _parse_iso_dt,
)


def _build_client() -> tuple[httpx.Client, float]:
    headers = {"User-Agent": "cti-rag/0.1"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
        return httpx.Client(timeout=60.0, headers=headers), 0.7
    print("[NVD] Uyarı: NVD_API_KEY yok, 6.2s hız limiti ile devam ediliyor.")
    return httpx.Client(timeout=60.0, headers=headers), 6.2


def _get_json_with_retry(
    client: httpx.Client,
    url: str,
    params: dict | None = None,
    allow_404: bool = False,
    max_retries: int = 4,
) -> dict:
    for attempt in range(max_retries):
        resp = client.get(url, params=params)
        if resp.status_code == 200:
            return resp.json()
        if allow_404 and resp.status_code == 404:
            return {"totalResults": 0, "vulnerabilities": []}
        if resp.status_code in (429, 500, 502, 503, 504):
            wait = min(30.0, 2.0 * (2**attempt))
            print(f"[NVD] HTTP {resp.status_code}, {wait:.1f}s sonra tekrar deneniyor...")
            time.sleep(wait)
            continue
        resp.raise_for_status()
    raise RuntimeError(f"NVD isteği {max_retries} denemede başarısız oldu: {url}")


def _upsert_vulnerabilities(vulns: list[dict]) -> tuple[int, int]:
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

    return len(cve_rows), len(product_rows)


def enrich_kev_from_nvd() -> dict[str, int]:
    client, sleep_sec = _build_client()
    total_cves = 0
    total_cpes = 0
    start_index = 0

    with client:
        while True:
            # hasKev değersiz flag parametresi olduğu için URL'de doğrudan gönderiyoruz
            url = (
                f"{NVD_API_URL}?hasKev"
                f"&startIndex={start_index}&resultsPerPage={RESULTS_PER_PAGE}"
            )
            payload = _get_json_with_retry(client, url)
            vulns = payload.get("vulnerabilities") or []
            total_results = int(payload.get("totalResults") or 0)

            c_cnt, p_cnt = _upsert_vulnerabilities(vulns)
            total_cves += c_cnt
            total_cpes += p_cnt
            print(
                f"[ENRICH:KEV] sayfa {start_index + len(vulns)}/{total_results} "
                f"(+{c_cnt} CVE, +{p_cnt} CPE)"
            )

            start_index += len(vulns)
            if start_index >= total_results or not vulns:
                break
            time.sleep(sleep_sec)

    return {"cves": total_cves, "cpes": total_cpes}


def _fetch_product_cves(
    client: httpx.Client,
    sleep_sec: float,
    vendor: str,
    product: str,
    max_per_product: int,
) -> tuple[int, int]:
    total_cves = 0
    total_cpes = 0

    for cpe_part in ("a", "o"):
        match_str = f"cpe:2.3:{cpe_part}:{vendor}:{product}"
        payload = _get_json_with_retry(
            client,
            NVD_API_URL,
            params={
                "virtualMatchString": match_str,
                "startIndex": 0,
                "resultsPerPage": RESULTS_PER_PAGE,
            },
            allow_404=True,
        )
        total_results = int(payload.get("totalResults") or 0)
        if total_results == 0:
            time.sleep(sleep_sec)
            continue

        vulns = payload.get("vulnerabilities") or []
        c_cnt, p_cnt = _upsert_vulnerabilities(vulns)
        total_cves += c_cnt
        total_cpes += p_cnt
        print(
            f"[ENRICH:ASSET] {match_str} | {len(vulns)}/{total_results} "
            f"(+{c_cnt} CVE, +{p_cnt} CPE)"
        )

        # Ürün çok büyükse (ör. OS çekirdeği) en güncel kayıtları kaçırmamak için sondan devam et
        start_index = len(vulns)
        if total_results > max_per_product:
            start_index = max(start_index, total_results - max_per_product)

        while start_index < total_results:
            time.sleep(sleep_sec)
            page = _get_json_with_retry(
                client,
                NVD_API_URL,
                params={
                    "virtualMatchString": match_str,
                    "startIndex": start_index,
                    "resultsPerPage": RESULTS_PER_PAGE,
                },
                allow_404=True,
            )
            page_vulns = page.get("vulnerabilities") or []
            if not page_vulns:
                break
            c_cnt, p_cnt = _upsert_vulnerabilities(page_vulns)
            total_cves += c_cnt
            total_cpes += p_cnt
            print(
                f"[ENRICH:ASSET] {match_str} | {start_index + len(page_vulns)}/{total_results} "
                f"(+{c_cnt} CVE, +{p_cnt} CPE)"
            )
            start_index += len(page_vulns)

        time.sleep(sleep_sec)
        break

    return total_cves, total_cpes


def enrich_assets_from_nvd(max_per_product: int = 2000) -> dict[str, int]:
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT vendor, product FROM assets ORDER BY vendor, product;")
            pairs = cur.fetchall()

    client, sleep_sec = _build_client()
    total_cves = 0
    total_cpes = 0

    with client:
        for vendor, product in pairs:
            c_cnt, p_cnt = _fetch_product_cves(
                client, sleep_sec, vendor, product, max_per_product=max_per_product
            )
            total_cves += c_cnt
            total_cpes += p_cnt

    return {"assets_checked": len(pairs), "cves": total_cves, "cpes": total_cpes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NVD KEV ve envanter CVE/CPE zenginleştirici")
    parser.add_argument("--kev", action="store_true", help="Sadece CISA KEV kayıtlarını zenginleştir")
    parser.add_argument("--assets", action="store_true", help="Sadece envanter ürünlerini çek")
    parser.add_argument("--max-per-product", type=int, default=2000)
    args = parser.parse_args()

    run_kev = args.kev or (not args.kev and not args.assets)
    run_assets = args.assets or (not args.kev and not args.assets)

    pool.open(wait=True)
    try:
        if run_kev:
            kev_res = enrich_kev_from_nvd()
            print(f"KEV ENRICH OK | cves={kev_res['cves']} | cpes={kev_res['cpes']}")
        if run_assets:
            asset_res = enrich_assets_from_nvd(max_per_product=args.max_per_product)
            print(
                f"ASSET ENRICH OK | assets={asset_res['assets_checked']} "
                f"| cves={asset_res['cves']} | cpes={asset_res['cpes']}"
            )
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*), count(cvss_score), count(embedding) FROM cves;")
                total, with_cvss, with_emb = cur.fetchone()
                cur.execute("SELECT count(*) FROM cve_affected_products;")
                total_cpes = cur.fetchone()[0]
        print(
            f"DB STATE | cves={total} | with_cvss={with_cvss} "
            f"| with_embedding={with_emb} | cpes={total_cpes}"
        )
    finally:
        pool.close()
