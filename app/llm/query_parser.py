import argparse
import re

from google import genai
from google.genai import types
from google.genai.errors import APIError
from pydantic import BaseModel, Field

from app.config import settings
from app.db import pool
from app.retrieval.hybrid_search import SearchFilters, hybrid_search

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FALLBACK_MODELS = ("gemini-3.8-flash", "gemini-3.5-flash-lite")

PARSER_SYSTEM_PROMPT = """You are a Cyber Threat Intelligence (CTI) query parser.
Convert the user's natural language question (Turkish or English) into structured database search filters.

Rules:
1. semantic_query: Always output concise English security keywords/phrases suitable for vector + full-text search against NVD/CISA CVE descriptions (e.g. "uzaktan kod çalıştırma" -> "remote code execution", "yetki yükseltme" -> "privilege escalation"). Leave empty only if the user asks purely for a specific CVE ID or a pure listing without a topic.
2. product_terms: Extract mentioned software/vendor names normalized to common technical tokens (e.g. ["postgresql"], ["nginx"], ["openssh"], ["openssl"]). Empty list if none mentioned.
3. environment: Set to "production" or "staging" only if explicitly requested; otherwise null.
4. only_my_assets: Set to true when the user asks about "our/my systems, servers, inventory, assets, bizde, envanterimiz, sunucularımız". Set to false when asking about general public threats, all KEVs, or a specific CVE ID without restricting to inventory.
5. min_cvss: Map "critical/kritik" -> 9.0, "high/yüksek" -> 7.0, or an explicit numeric score if stated; otherwise null.
6. days: Extract rolling time windows in days (e.g. "son 7 gün" -> 7, "son 1 ay" -> 30); otherwise null.
7. kev_only: Set to true if the user mentions CISA KEV, "aktif istismar", "actively exploited", or "known exploited".
8. cve_id: Extract exact CVE ID (uppercase, e.g. "CVE-2024-3094") if present; otherwise null.
"""


class ParsedQuery(BaseModel):
    semantic_query: str = Field(
        default="",
        description="Concise English technical search terms for vector/FTS retrieval.",
    )
    product_terms: list[str] = Field(
        default_factory=list,
        description="Mentioned software products or vendors.",
    )
    environment: str | None = Field(
        default=None,
        description="Target asset environment such as production or staging.",
    )
    only_my_assets: bool = Field(
        default=False,
        description="True only if the query scopes to the user's own inventory/assets.",
    )
    min_cvss: float | None = Field(
        default=None,
        description="Minimum CVSS base score threshold.",
    )
    days: int | None = Field(
        default=None,
        description="Rolling lookback window in days.",
    )
    kev_only: bool = Field(
        default=False,
        description="True if restricted to CISA Known Exploited Vulnerabilities.",
    )
    cve_id: str | None = Field(
        default=None,
        description="Explicit CVE identifier if mentioned.",
    )


def get_genai_client() -> genai.Client:
    if not settings.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY .env dosyasında tanımlı değil.")
    return genai.Client(api_key=settings.gemini_api_key)


def _generate_with_fallback(client: genai.Client, user_query: str):
    candidates = [
        settings.gemini_model,
        *(m for m in FALLBACK_MODELS if m != settings.gemini_model),
    ]
    last_err: Exception | None = None
    for model_name in candidates:
        try:
            return client.models.generate_content(
                model=model_name,
                contents=user_query,
                config=types.GenerateContentConfig(
                    system_instruction=PARSER_SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=ParsedQuery,
                    temperature=0.0,
                ),
            )
        except APIError as err:
            if err.code in (429, 500, 503, 504):
                print(f"[LLM] {model_name} HTTP {err.code}, yedek modele geçiliyor...")
                last_err = err
                continue
            raise
    raise RuntimeError(f"Tüm Gemini modelleri geçici hata döndü: {last_err}")


def parse_user_query(user_query: str, limit: int = 10) -> SearchFilters:
    client = get_genai_client()
    response = _generate_with_fallback(client, user_query)

    parsed: ParsedQuery | None = response.parsed
    if parsed is None:
        if not response.text:
            raise RuntimeError("Gemini query parser boş yanıt döndü.")
        parsed = ParsedQuery.model_validate_json(response.text)

    # Deterministik güvenlik ağı: LLM CVE ID'yi kaçırırsa regex ile yakala
    cve_id = parsed.cve_id.upper() if parsed.cve_id else None
    if not cve_id:
        match = CVE_REGEX.search(user_query)
        if match:
            cve_id = match.group(0).upper()

    return SearchFilters(
        semantic_query=parsed.semantic_query.strip(),
        product_terms=[p.strip() for p in parsed.product_terms if p.strip()],
        environment=parsed.environment.strip() if parsed.environment else None,
        only_my_assets=parsed.only_my_assets,
        min_cvss=parsed.min_cvss,
        days=parsed.days,
        kev_only=parsed.kev_only,
        cve_id=cve_id,
        limit=limit,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gemini Structured Query Parser testi")
    parser.add_argument("query", type=str, help="Doğal dil sorusu")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    filters = parse_user_query(args.query, limit=args.limit)
    print(f"PARSED FILTERS: {filters}")

    pool.open(wait=True)
    try:
        hits = hybrid_search(filters)
        print(f"RETRIEVED HITS: {len(hits)}")
        for h in hits:
            print(
                f"- {h.cve_id} | cvss={h.cvss_score} | kev={h.is_kev} "
                f"| rrf={h.rrf_score:.4f} | {h.description[:120]}..."
            )
    finally:
        pool.close()
