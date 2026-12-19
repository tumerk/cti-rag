import argparse
import time

from fastembed import TextEmbedding

from app.config import settings
from app.db import pool

SELECT_PENDING_SQL = """
SELECT cve_id, severity, description
FROM cves
WHERE embedding IS NULL
  AND description <> ''
ORDER BY published_at DESC NULLS LAST, cve_id
LIMIT %s;
"""

UPDATE_EMBEDDING_SQL = """
UPDATE cves
SET embedding = %s,
    updated_at = NOW()
WHERE cve_id = %s;
"""

_model: TextEmbedding | None = None


def get_embedding_model() -> TextEmbedding:
    global _model
    if _model is None:
        _model = TextEmbedding(model_name=settings.embedding_model)
    return _model


def embed_query(text: str) -> list[float]:
    model = get_embedding_model()
    vector = next(model.embed([text]))
    return vector.tolist()


def embed_pending_cves(batch_size: int = 128, limit: int | None = None) -> dict[str, int]:
    model = get_embedding_model()
    processed = 0
    started_at = time.perf_counter()

    while True:
        fetch_size = batch_size
        if limit is not None:
            remaining = limit - processed
            if remaining <= 0:
                break
            fetch_size = min(batch_size, remaining)

        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(SELECT_PENDING_SQL, (fetch_size,))
                rows = cur.fetchall()

        if not rows:
            break

        texts = [
            f"{cve_id} | {severity or 'UNKNOWN'} | {desc}"
            for cve_id, severity, desc in rows
        ]
        vectors = list(model.embed(texts, batch_size=batch_size))
        updates = [
            (vec.tolist(), cve_id)
            for (cve_id, _, _), vec in zip(rows, vectors, strict=True)
        ]

        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.executemany(UPDATE_EMBEDDING_SQL, updates)

        processed += len(updates)
        elapsed = time.perf_counter() - started_at
        rate = processed / elapsed if elapsed > 0 else 0.0
        print(f"[EMBED] {processed} CVE vektörlendi ({rate:.1f} kayıt/sn)")

    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM cves WHERE embedding IS NOT NULL;")
            total_embedded = cur.fetchone()[0]
            cur.execute("SELECT count(*) FROM cves WHERE embedding IS NULL AND description <> '';")
            total_pending = cur.fetchone()[0]

    return {
        "processed_now": processed,
        "total_embedded": total_embedded,
        "total_pending": total_pending,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CVE kayıtlarını yerelde vektörle (fastembed)")
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--limit", type=int, default=None, help="Test için üst sınır")
    args = parser.parse_args()

    pool.open(wait=True)
    try:
        res = embed_pending_cves(batch_size=args.batch_size, limit=args.limit)
        print(
            f"EMBED OK | processed_now={res['processed_now']} "
            f"| total_embedded={res['total_embedded']} "
            f"| total_pending={res['total_pending']}"
        )
    finally:
        pool.close()
