from contextlib import asynccontextmanager
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Query
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import BaseModel, Field
from pathlib import Path
from fastapi.responses import FileResponse

from app.db import pool
from app.llm.synthesizer import SynthesizedAnswer, ask_cti


@asynccontextmanager
async def lifespan(_: FastAPI):
    pool.open(wait=True)
    try:
        yield
    finally:
        pool.close()


app = FastAPI(
    title="CTI-RAG API",
    version="0.1.0",
    description="NVD + CISA KEV hibrit arama ve envanter eşleştirmeli CTI RAG servisi.",
    lifespan=lifespan,
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

@app.get("/", include_in_schema=False)
def root():
    return FileResponse(STATIC_INDEX)

class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=60)
    environment: str = Field(default="production", max_length=40)


class AssetOut(BaseModel):
    id: int
    name: str
    vendor: str
    product: str
    version: str
    environment: str


class AskRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    limit: int = Field(default=5, ge=1, le=20)


class AskResponse(BaseModel):
    query: str
    model_used: str | None
    ungrounded_cves: list[str]
    filters: dict
    answer: SynthesizedAnswer
    hits: list[dict]


@app.get("/health")
def health_check():
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*), count(*) FILTER (WHERE is_kev) FROM cves;")
            total_cves, total_kev = cur.fetchone()
            cur.execute("SELECT count(*) FROM assets;")
            total_assets = cur.fetchone()[0]
    return {
        "status": "ok",
        "cves": total_cves,
        "kev": total_kev,
        "assets": total_assets,
    }


@app.get("/assets", response_model=list[AssetOut])
def list_assets(environment: str | None = Query(default=None)):
    with pool.connection() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            if environment:
                cur.execute(
                    """
                    SELECT id, name, vendor, product, version, environment
                    FROM assets
                    WHERE LOWER(environment) = LOWER(%s)
                    ORDER BY id;
                    """,
                    (environment.strip(),),
                )
            else:
                cur.execute(
                    """
                    SELECT id, name, vendor, product, version, environment
                    FROM assets
                    ORDER BY id;
                    """
                )
            return cur.fetchall()


@app.post("/assets", response_model=AssetOut, status_code=201)
def create_asset(payload: AssetCreate):
    try:
        with pool.connection() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    """
                    INSERT INTO assets (name, vendor, product, version, environment)
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING id, name, vendor, product, version, environment;
                    """,
                    (
                        payload.name.strip(),
                        payload.vendor.strip().lower(),
                        payload.product.strip().lower(),
                        payload.version.strip(),
                        payload.environment.strip().lower(),
                    ),
                )
                return cur.fetchone()
    except UniqueViolation as err:
        raise HTTPException(status_code=409, detail="Bu varlık kaydı zaten mevcut.") from err


@app.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: int):
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM assets WHERE id = %s;", (asset_id,))
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Varlık bulunamadı.")


@app.post("/ask", response_model=AskResponse)
def ask_endpoint(payload: AskRequest):
    try:
        rag = ask_cti(payload.query, limit=payload.limit)
    except RuntimeError as err:
        raise HTTPException(status_code=503, detail=str(err)) from err

    hits = [
        {
            "cve_id": r.cve_id,
            "published_at": r.published_at.isoformat() if r.published_at else None,
            "cvss_score": r.cvss_score,
            "severity": r.severity,
            "is_kev": r.is_kev,
            "kev_due_date": r.kev_due_date.isoformat() if r.kev_due_date else None,
            "rrf_score": round(r.rrf_score, 6),
            "asset_matches": [asdict(m) for m in r.asset_matches],
            "references": r.references[:3],
        }
        for r in rag.results
    ]
    return AskResponse(
        query=rag.query,
        model_used=rag.model_used,
        ungrounded_cves=rag.ungrounded_cves,
        filters=asdict(rag.filters),
        answer=rag.answer,
        hits=hits,
    )