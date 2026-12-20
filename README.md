# CTI-RAG

A grounded Cyber Threat Intelligence (CTI) Retrieval-Augmented Generation service that correlates NVD CVE records and CISA Known Exploited Vulnerabilities (KEV) against an internal software asset inventory.

Instead of relying on an LLM to recall vulnerability data or judge version ranges, the system separates **deterministic filtering & version matching** (PostgreSQL + PEP 440 parser) from **semantic retrieval & grounded synthesis** (local ONNX embeddings + Gemini Structured Outputs).

## Architecture

```text
Natural Language Query (TR / EN)
        │
        ▼
[1. Query Parser]           Gemini Structured Outputs (Pydantic schema + CVE regex fallback)
        │                   Extracts: semantic_query (EN), product_terms, min_cvss, days, kev_only, environment
        ▼
[2. Hybrid Retrieval]       PostgreSQL + pgvector
        │                   • Deterministic SQL pre-filtering (assets, CVSS, KEV, date window)
        │                   • Vector search (BGE-small-en-v1.5, cosine distance <=>)
        │                   • Full-text search (tsvector + websearch_to_tsquery)
        │                   • Reciprocal Rank Fusion (RRF, k=60)
        ▼
[3. Version Verification]   Deterministic PEP 440 matcher (app/retrieval/version_matcher.py)
        │                   Classifies each asset vs. NVD CPE ranges -> confirmed | manual_review | not_affected
        ▼
[4. Grounded Synthesis]     Gemini Structured Outputs + Post-Generation Audit
                            • Zero-hit short-circuit (skips LLM when DB returns 0 rows)
                            • UTC date injection for overdue CISA KEV deadline checks
                            • Regex audit flags/filters any CVE ID absent from retrieved context
```

## Key Features

- **Dual-Source Ingestion & Enrichment:** Ingests CISA KEV catalog and NVD API v2.0 vulnerabilities (`cves` and `cve_affected_products`), with targeted enrichment (`hasKev` and `virtualMatchString` per inventory CPE) to populate CVSS scores, references, and CPE version bounds.
- **Local Batch Embeddings:** Generates 384-dimensional embeddings locally via `fastembed` (`BAAI/bge-small-en-v1.5`) in resumable batches without external embedding API costs.
- **Hybrid Search with RRF:** Combines `pgvector` semantic similarity and PostgreSQL full-text search using Reciprocal Rank Fusion (`1 / (60 + rank)`).
- **Conservative Version Matching:** Uses `packaging.version` (PEP 440) to validate asset versions against NVD CPE exact/range rules. Non-PEP 440 versions (e.g., OpenSSH `9.3p1`) or wildcard CPEs are marked `manual_review` rather than silently dropped.
- **Hallucination Guardrails:** Strict Pydantic output schemas, explicit reporting of `null` database fields under `data_limitations`, and post-generation CVE ID auditing.
- **Model Fallback Chain:** Automatically falls back across configured Gemini models on transient `429/5xx` API errors.
- **Operator Console UI & REST API:** FastAPI service exposing `/ask`, `/assets`, `/health`, Swagger docs (`/docs`), and a zero-dependency web console at `/`.

## Tech Stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic
- **Database:** PostgreSQL, `pgvector`, `psycopg` / `psycopg_pool`
- **Embeddings:** `fastembed` (`BAAI/bge-small-en-v1.5` ONNX)
- **LLM:** Google Gemini API (`google-genai` SDK, Structured Outputs)
- **Dependency Management:** `uv`
- **Frontend:** Vanilla HTML/CSS/JavaScript (`app/static/index.html`)

## Project Structure

```text
cti-rag/
├── app/
│   ├── config.py                  # Pydantic settings (.env loader)
│   ├── db.py                      # PostgreSQL connection pool
│   ├── main.py                    # FastAPI app, routes, lifespan
│   ├── static/
│   │   └── index.html             # Operator console UI
│   ├── ingestion/
│   │   ├── cisa_kev.py            # CISA KEV catalog sync
│   │   ├── nvd_client.py          # Rolling window NVD API v2.0 sync
│   │   ├── nvd_enricher.py        # NVD KEV & asset CPE/CVSS enricher
│   │   └── embedder.py            # Resumable local fastembed batch worker
│   ├── retrieval/
│   │   ├── version_matcher.py     # Deterministic PEP 440 CPE rule evaluator
│   │   └── hybrid_search.py       # SQL filters + pgvector/FTS RRF search
│   └── llm/
│       ├── query_parser.py        # Natural language -> SearchFilters
│       └── synthesizer.py         # Grounded RAG synthesis & CVE audit
├── pyproject.toml
└── uv.lock
```

## Setup & Usage

### 1. Prerequisites
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- PostgreSQL with the `pgvector` extension enabled (e.g., via Docker)
- A Google Gemini API key (and optionally an NVD API key for higher rate limits)

### 2. Install Dependencies & Configure Environment

```zsh
uv sync
```

Create a `.env` file in the project root (verify variable names against `app/config.py`):

```dotenv
DATABASE_URL=postgresql://user:password@localhost:5432/cti_rag
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.8-flash
NVD_API_KEY=your_optional_nvd_api_key
```

Start PostgreSQL and apply your database schema / initial `assets` seed before running ingestion.

### 3. Run the Ingestion Pipeline

```zsh
# 1) Sync CISA Known Exploited Vulnerabilities
uv run python -u -m app.ingestion.cisa_kev

# 2) Sync recent NVD CVEs (e.g. last 7 days)
uv run python -u -m app.ingestion.nvd_client --days 7

# 3) Enrich KEV entries and internal asset products with NVD CVSS/CPE metadata
uv run python -u -m app.ingestion.nvd_enricher

# 4) Generate local vector embeddings for pending records
uv run python -u -m app.ingestion.embedder
```

### 4. Start the API & Operator Console

```zsh
uv run uvicorn app.main:app --reload --port 8000
```

- **Operator Console UI:** `http://127.0.0.1:8000`
- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### 5. CLI Verification Tools

```zsh
# Run deterministic version matcher self-tests
uv run python -m app.retrieval.version_matcher

# Test hybrid retrieval directly against PostgreSQL
uv run python -m app.retrieval.hybrid_search --query "" --min-cvss 7.0 --limit 10

# Run end-to-end RAG query from terminal
uv run python -m app.llm.synthesizer "bizim envanterimizdeki sunucuları etkileyen yüksek veya kritik zafiyetler neler?"
```

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the operator console UI (`app/static/index.html`) |
| `GET` | `/health` | Returns DB status and counts (`cves`, `kev`, `assets`) |
| `GET` | `/assets` | Lists internal assets (optional `?environment=production` filter) |
| `POST` | `/assets` | Adds a new software asset (`name`, `vendor`, `product`, `version`, `environment`) |
| `DELETE` | `/assets/{asset_id}` | Removes an asset by ID |
| `POST` | `/ask` | Runs query parsing, RRF hybrid search, version matching, and grounded synthesis |

## Known Limitations & Trade-offs

- **Non-PEP 440 Versioning:** Software using distro suffixes or custom schemes (e.g., `9.3p1`, `1.1.1w`) cannot be strictly ordered with PEP 440 and intentionally falls back to `manual_review` to avoid false negatives.
- **CPE Vendor Drift:** NVD occasionally changes vendor identifiers over time (e.g., `nginx:nginx` vs. `f5:nginx`). Asset entries must match the CPE `vendor:product` tuple used in NVD records.
- **Newly Published CVEs:** Very recent NVD entries in *"Awaiting Analysis"* state may lack CVSS and CPE data until NVD completes enrichment; the synthesizer explicitly surfaces these gaps under `data_limitations`.
- **New Asset Enrichment:** Adding a new product via `POST /assets` does not automatically fetch historical NVD records; run `uv run python -u -m app.ingestion.nvd_enricher --assets` followed by `embedder` to index its CVEs.

[Türkçe README](readme.tr.md)
