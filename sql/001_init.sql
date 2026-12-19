CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS assets (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    version TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'production',
    cpe_prefix TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (vendor, product, version, environment)
);

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    published_at TIMESTAMPTZ,
    last_modified_at TIMESTAMPTZ,
    cvss_score NUMERIC(3,1),
    cvss_version TEXT,
    cvss_vector TEXT,
    severity TEXT,
    description TEXT NOT NULL DEFAULT '',
    is_kev BOOLEAN NOT NULL DEFAULT FALSE,
    kev_date_added DATE,
    kev_due_date DATE,
    kev_ransomware_use TEXT,
    references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding vector(384),
    search_tsv tsvector GENERATED ALWAYS AS (
        to_tsvector('english', coalesce(cve_id, '') || ' ' || coalesce(description, ''))
    ) STORED,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cve_affected_products (
    id BIGSERIAL PRIMARY KEY,
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    cpe_criteria TEXT NOT NULL,
    version_exact TEXT,
    version_start_inc TEXT,
    version_start_exc TEXT,
    version_end_inc TEXT,
    version_end_exc TEXT,
    UNIQUE NULLS NOT DISTINCT (
        cve_id,
        cpe_criteria,
        version_exact,
        version_start_inc,
        version_start_exc,
        version_end_inc,
        version_end_exc
    )
);

CREATE TABLE IF NOT EXISTS intel_articles (
    id BIGSERIAL PRIMARY KEY,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    published_at TIMESTAMPTZ,
    chunk_text TEXT NOT NULL,
    mentioned_cves TEXT[] NOT NULL DEFAULT '{}',
    embedding vector(384),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (url, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_assets_vendor_product ON assets (vendor, product);
CREATE INDEX IF NOT EXISTS idx_cves_published_at ON cves (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves (cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_is_kev ON cves (is_kev) WHERE is_kev = TRUE;
CREATE INDEX IF NOT EXISTS idx_cves_search_tsv ON cves USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_cves_embedding_hnsw ON cves USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_cve_affected_vendor_product ON cve_affected_products (vendor, product);
CREATE INDEX IF NOT EXISTS idx_cve_affected_cve_id ON cve_affected_products (cve_id);
CREATE INDEX IF NOT EXISTS idx_intel_mentioned_cves ON intel_articles USING GIN (mentioned_cves);
CREATE INDEX IF NOT EXISTS idx_intel_embedding_hnsw ON intel_articles USING hnsw (embedding vector_cosine_ops);
