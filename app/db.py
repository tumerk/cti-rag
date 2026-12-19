from pgvector.psycopg import register_vector
from psycopg import Connection
from psycopg_pool import ConnectionPool

from app.config import settings


def _configure_conn(conn: Connection) -> None:
    register_vector(conn)


pool = ConnectionPool(
    conninfo=settings.database_url,
    min_size=1,
    max_size=5,
    configure=_configure_conn,
    open=False,
)


if __name__ == "__main__":
    pool.open(wait=True)
    try:
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT extversion FROM pg_extension WHERE extname = 'vector';"
                )
                ext_row = cur.fetchone()

                cur.execute(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' ORDER BY table_name;"
                )
                tables = [row[0] for row in cur.fetchall()]

                cur.execute("SELECT count(*) FROM assets;")
                asset_count = cur.fetchone()[0]

                print(f"DB OK | pgvector={ext_row[0] if ext_row else 'MISSING'}")
                print(f"Tables ({len(tables)}): {', '.join(tables)}")
                print(f"Seeded assets: {asset_count}")
    finally:
        pool.close()
