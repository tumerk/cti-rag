import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from app.security.masking import AssetMasker


from google.genai import types
from google.genai.errors import APIError
from pydantic import BaseModel, Field

from app.config import settings
from app.db import pool
from app.llm.query_parser import (
    CVE_REGEX,
    FALLBACK_MODELS,
    get_genai_client,
    parse_user_query,
)
from app.retrieval.hybrid_search import SearchFilters, SearchResult, hybrid_search

SYNTHESIZER_SYSTEM_PROMPT = """You are a Cyber Threat Intelligence (CTI) analyst.
Answer the user's question STRICTLY using the provided JSON retrieval context.

Hard Grounding Rules:
1. Match the user's question language across EVERY single output string field (`summary`, `findings[].risk_summary`, `findings[].recommended_action`, and `data_limitations[]`). Never switch to English mid-JSON when the user asks in Turkish, even though the retrieved CVE context is in English. Always use proper Turkish UTF-8 characters (ç, ğ, ı, İ, ö, ş, ü), keeping only standard security terms (RCE, CVSS, CISA KEV, CPE, authentication bypass) in English.
2. NEVER mention any CVE ID that is not present in the provided JSON context.
3. NEVER invent or recall CVSS scores, affected versions, patch versions, or exploit details from training memory. If a field is null/empty (for example cvss_score is null), explicitly note it is missing in the local database.
4. Distinguish clearly between "confirmed" and "manual_review" asset matches when assets are present.
5. Prioritize CISA KEV entries and higher CVSS scores when ordering findings, and compare KEV due dates against Current Date (UTC) to note overdue deadlines.
6. Every finding must tie directly to one retrieved CVE record.
7. Keep anonymized asset identifiers (e.g., ASSET_01, ASSET_02) EXACTLY as written in the context; never translate, reformat, or alter them.
"""



class FindingItem(BaseModel):
    cve_id: str = Field(description="Exact CVE ID from the retrieved context.")
    risk_summary: str = Field(
        description="Concise technical explanation strictly grounded in the retrieved description and KEV/CVSS fields."
    )
    affected_assets: list[str] = Field(
        default_factory=list,
        description="Matched internal assets with their match status, or empty list if none.",
    )
    recommended_action: str = Field(
        description="Concrete next step grounded in KEV due date / references / manual review status."
    )


class SynthesizedAnswer(BaseModel):
    summary: str = Field(description="Direct high-level answer to the user's question.")
    findings: list[FindingItem] = Field(default_factory=list)
    data_limitations: list[str] = Field(
        default_factory=list,
        description="Explicit gaps in retrieved data (e.g. missing CVSS scores, manual_review versions).",
    )


@dataclass
class RagResponse:
    query: str
    filters: SearchFilters
    results: list[SearchResult]
    answer: SynthesizedAnswer
    model_used: str | None
    ungrounded_cves: list[str]


def _serialize_context(
    results: list[SearchResult], masker: AssetMasker | None = None
) -> str:
    payload = []
    for r in results:
        payload.append(
            {
                "cve_id": r.cve_id,
                "published_at": r.published_at.isoformat() if r.published_at else None,
                "cvss_score": r.cvss_score,
                "severity": r.severity,
                "is_kev": r.is_kev,
                "kev_date_added": r.kev_date_added.isoformat() if r.kev_date_added else None,
                "kev_due_date": r.kev_due_date.isoformat() if r.kev_due_date else None,
                "kev_ransomware_use": r.kev_ransomware_use,
                "description": r.description,
                "asset_matches": [
                    {
                        "name": m.name,
                        "product": f"{m.vendor}:{m.product}",
                        "version": m.version,
                        "environment": m.environment,
                        "status": m.status,
                    }
                    for m in r.asset_matches
                ],
                "references": [ref.get("url") for ref in r.references[:3] if ref.get("url")],
            }
        )
    if masker is not None:
        payload = masker.mask_context(payload)
    return json.dumps(payload, ensure_ascii=False, indent=2)



def _audit_grounding(answer: SynthesizedAnswer, allowed_cves: set[str]) -> list[str]:
    serialized = answer.model_dump_json()
    mentioned = {m.upper() for m in CVE_REGEX.findall(serialized)}
    return sorted(mentioned - allowed_cves)


def _generate_synthesis_with_fallback(prompt: str) -> tuple[SynthesizedAnswer, str]:
    client = get_genai_client()
    candidates = [
        settings.gemini_model,
        *(m for m in FALLBACK_MODELS if m != settings.gemini_model),
    ]
    last_err: Exception | None = None
    for model_name in candidates:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=SYNTHESIZER_SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=SynthesizedAnswer,
                    temperature=0.1,
                ),
            )
            parsed: SynthesizedAnswer | None = response.parsed
            if parsed is None:
                if not response.text:
                    raise RuntimeError("Gemini synthesizer boş yanıt döndü.")
                parsed = SynthesizedAnswer.model_validate_json(response.text)
            return parsed, model_name
        except APIError as err:
            if err.code in (429, 500, 503, 504):
                print(f"[LLM] {model_name} HTTP {err.code}, yedek modele geçiliyor...")
                last_err = err
                continue
            raise
    raise RuntimeError(f"Tüm Gemini modelleri geçici hata döndü: {last_err}")


def synthesize_answer(
    user_query: str, filters: SearchFilters, results: list[SearchResult]
) -> RagResponse:
    if not results:
          masker = AssetMasker()
    context_json = _serialize_context(results, masker=masker)
    safe_query = masker.mask_text(user_query)

    today_utc = datetime.now(timezone.utc).date().isoformat()
    prompt = (
        f"Current Date (UTC): {today_utc}\n\n"
        f"User Question:\n{safe_query}\n\n"
        f"Retrieved CVE Context ({len(results)} records):\n{context_json}"
    )
    answer, model_used = _generate_synthesis_with_fallback(prompt)

    retrieved_ids = {r.cve_id.upper() for r in results}
    context_cves = retrieved_ids | {m.upper() for m in CVE_REGEX.findall(context_json)}

    # 1) Birincil bulgu listesinde yalnızca doğrudan dönen CVE'ler kalabilir
    invalid_findings = [
        f.cve_id for f in answer.findings if f.cve_id.upper() not in retrieved_ids
    ]
    if invalid_findings:
        answer.findings = [
            f for f in answer.findings if f.cve_id.upper() in retrieved_ids
        ]

    # 2) Tüm metinde bağlamda hiç geçmeyen CVE var mı? (unmask öncesi denetlenir)
    ungrounded = _audit_grounding(answer, context_cves)
    if invalid_findings or ungrounded:
        flagged = sorted(set(invalid_findings) | set(ungrounded))
        answer.data_limitations.append(
            f"Grounding denetimi bağlam dışı CVE referansı tespit etti: {', '.join(flagged)}"
        )

    # 3) ASSET_XX alias'larını yerelde gerçek varlık adlarına geri çevir
    answer = masker.unmask_object(answer)

    return RagResponse(
        query=user_query,
        filters=filters,
        results=results,
        answer=answer,
        model_used=model_used,
        ungrounded_cves=ungrounded,
    )


    context_json = _serialize_context(results)
    today_utc = datetime.now(timezone.utc).date().isoformat()
    prompt = (
        f"Current Date (UTC): {today_utc}\n\n"
        f"User Question:\n{user_query}\n\n"
        f"Retrieved CVE Context ({len(results)} records):\n{context_json}"
    )
    answer, model_used = _generate_synthesis_with_fallback(prompt)

    retrieved_ids = {r.cve_id.upper() for r in results}
    context_cves = retrieved_ids | {m.upper() for m in CVE_REGEX.findall(context_json)}

    # 1) Birincil bulgu listesinde yalnızca doğrudan dönen CVE'ler kalabilir
    invalid_findings = [
        f.cve_id for f in answer.findings if f.cve_id.upper() not in retrieved_ids
    ]
    if invalid_findings:
        answer.findings = [
            f for f in answer.findings if f.cve_id.upper() in retrieved_ids
        ]

    # 2) Tüm metinde bağlamda hiç geçmeyen CVE var mı?
    ungrounded = _audit_grounding(answer, context_cves)
    if invalid_findings or ungrounded:
        flagged = sorted(set(invalid_findings) | set(ungrounded))
        answer.data_limitations.append(
            f"Grounding denetimi bağlam dışı CVE referansı tespit etti: {', '.join(flagged)}"
        )

    return RagResponse(
        query=user_query,
        filters=filters,
        results=results,
        answer=answer,
        model_used=model_used,
        ungrounded_cves=ungrounded,
    )


def ask_cti(user_query: str, limit: int = 5) -> RagResponse:
    filters = parse_user_query(user_query, limit=limit)
    results = hybrid_search(filters)
    return synthesize_answer(user_query, filters, results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CTI-RAG uçtan uca sorgu testi")
    parser.add_argument("query", type=str, help="Doğal dil CTI sorusu")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    pool.open(wait=True)
    try:
        rag = ask_cti(args.query, limit=args.limit)
        print(f"MODEL: {rag.model_used} | HITS: {len(rag.results)} | UNGROUNDED: {rag.ungrounded_cves}")
        print("\n=== ÖZET ===")
        print(rag.answer.summary)

        print("\n=== BULGULAR ===")
        for item in rag.answer.findings:
            assets_txt = ", ".join(item.affected_assets) if item.affected_assets else "-"
            print(f"- {item.cve_id}")
            print(f"  Risk     : {item.risk_summary}")
            print(f"  Varlıklar: {assets_txt}")
            print(f"  Aksiyon  : {item.recommended_action}")

        if rag.answer.data_limitations:
            print("\n=== VERİ SINIRLILIKLARI ===")
            for lim in rag.answer.data_limitations:
                print(f"- {lim}")
    finally:
        pool.close()
