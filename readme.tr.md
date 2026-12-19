# CTI-RAG

NVD CVE kayıtları ile CISA Known Exploited Vulnerabilities (KEV) kataloğunu dahili yazılım varlık envanteriyle eşleştiren, grounding denetimli bir Cyber Threat Intelligence (CTI) RAG servisi.

Sistem, zafiyet verilerini hatırlamak veya sürüm aralıklarını tahmin etmek için LLM'e güvenmek yerine **deterministik filtreleme ve sürüm eşleştirmeyi** (PostgreSQL + PEP 440 parser) **anlamsal arama ve grounding denetimli sentezden** (yerel ONNX embeddings + Gemini Structured Outputs) ayırır.

## Mimari

```text
Doğal Dil Sorgusu (TR / EN)
        │
        ▼
[1. Query Parser]           Gemini Structured Outputs (Pydantic şeması + CVE regex fallback)
        │                   Çıkarılanlar: semantic_query (EN), product_terms, min_cvss, days, kev_only, environment
        ▼
[2. Hybrid Retrieval]       PostgreSQL + pgvector
        │                   • Deterministik SQL ön filtreleme (varlıklar, CVSS, KEV, tarih penceresi)
        │                   • Vector search (BGE-small-en-v1.5, cosine distance <=>)
        │                   • Full-text search (tsvector + websearch_to_tsquery)
        │                   • Reciprocal Rank Fusion (RRF, k=60)
        ▼
[3. Sürüm Doğrulama]        Deterministik PEP 440 matcher (app/retrieval/version_matcher.py)
        │                   Her varlığı NVD CPE aralıklarıyla karşılaştırır -> confirmed | manual_review | not_affected
        ▼
[4. Grounded Sentez]        Gemini Structured Outputs + Üretim Sonrası Denetim
                            • Zero-hit short-circuit (DB 0 kayıt dönerse LLM çağrılmaz)
                            • Süresi geçmiş CISA KEV tarihleri için UTC tarih enjeksiyonu
                            • Regex denetimi bağlamda bulunmayan CVE ID'leri yakalar ve filtreler
```

## Temel Özellikler

- **Çift Kaynaklı Ingestion ve Zenginleştirme:** CISA KEV kataloğunu ve NVD API v2.0 zafiyetlerini (`cves` ve `cve_affected_products`) içeri aktarır; `hasKev` ve envanter bazlı `virtualMatchString` sorgularıyla eksik CVSS skorlarını, referansları ve CPE sürüm aralıklarını tamamlar.
- **Yerel Batch Embeddings:** Harici embedding API maliyeti olmadan `fastembed` (`BAAI/bge-small-en-v1.5`) ile 384 boyutlu vektörleri yerel olarak ve kaldığı yerden devam edebilen batch'ler halinde üretir.
- **RRF ile Hybrid Search:** `pgvector` anlamsal benzerliği ile PostgreSQL full-text search sonuçlarını Reciprocal Rank Fusion (`1 / (60 + rank)`) formülüyle birleştirir.
- **Korumacı Sürüm Eşleştirme:** `packaging.version` (PEP 440) kullanarak varlık sürümlerini NVD CPE tam/aralık kurallarına göre doğrular. PEP 440 dışı sürümler (ör. OpenSSH `9.3p1`) veya wildcard CPE kuralları yanlış negatif üretmemek için sessizce elenmek yerine `manual_review` olarak işaretlenir.
- **Halüsinasyon Korumaları:** Katı Pydantic çıktı şemaları, veritabanında `null` olan alanların `data_limitations` altında açıkça raporlanması ve üretim sonrası CVE ID regex denetimi.
- **Model Fallback Zinciri:** Geçici `429/5xx` API hatalarında tanımlı yedek Gemini modellerine otomatik geçiş yapar.
- **Operatör Konsolu ve REST API:** `/ask`, `/assets`, `/health` endpoint'lerini, Swagger dokümantasyonunu (`/docs`) ve harici kütüphane bağımlılığı olmayan web arayüzünü (`/`) tek bir FastAPI servisi üzerinden sunar.

## Teknoloji Yığını

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic
- **Veritabanı:** PostgreSQL, `pgvector`, `psycopg` / `psycopg_pool`
- **Embeddings:** `fastembed` (`BAAI/bge-small-en-v1.5` ONNX)
- **LLM:** Google Gemini API (`google-genai` SDK, Structured Outputs)
- **Paket Yönetimi:** `uv`
- **Frontend:** Vanilla HTML/CSS/JavaScript (`app/static/index.html`)

## Proje Yapısı

```text
cti-rag/
├── app/
│   ├── config.py                  # Pydantic settings (.env yükleyici)
│   ├── db.py                      # PostgreSQL connection pool
│   ├── main.py                    # FastAPI uygulaması, route'lar, lifespan
│   ├── static/
│   │   └── index.html             # Operatör konsolu arayüzü
│   ├── ingestion/
│   │   ├── cisa_kev.py            # CISA KEV katalog senkronizasyonu
│   │   ├── nvd_client.py          # Belirli gün aralığı için NVD API v2.0 senkronizasyonu
│   │   ├── nvd_enricher.py        # NVD KEV ve envanter CPE/CVSS zenginleştirici
│   │   └── embedder.py            # Kaldığı yerden devam eden yerel fastembed worker
│   ├── retrieval/
│   │   ├── version_matcher.py     # Deterministik PEP 440 CPE kural değerlendirici
│   │   └── hybrid_search.py       # SQL filtreleri + pgvector/FTS RRF arama
│   └── llm/
│       ├── query_parser.py        # Doğal dil -> SearchFilters
│       └── synthesizer.py         # Grounded RAG sentezi ve CVE denetimi
├── pyproject.toml
└── uv.lock
```

## Kurulum ve Kullanım

### 1. Ön Koşullar
- Python 3.12+ ve [`uv`](https://docs.astral.sh/uv/)
- `pgvector` eklentisi etkinleştirilmiş PostgreSQL (ör. Docker üzerinden)
- Google Gemini API anahtarı (daha yüksek hız limiti için isteğe bağlı NVD API anahtarı)

### 2. Bağımlılıkları Kurma ve Ortam Değişkenleri

```zsh
uv sync
```

Proje kök dizininde `.env` dosyası oluşturun (değişken adlarını `app/config.py` ile doğrulayın):

```dotenv
DATABASE_URL=postgresql://user:password@localhost:5432/cti_rag
GEMINI_API_KEY=gemini_api_anahtariniz
GEMINI_MODEL=gemini-3.8-flash
NVD_API_KEY=istege_bagli_nvd_api_anahtariniz
```

Ingestion adımlarından önce PostgreSQL'i başlatıp veritabanı şemasını ve başlangıç `assets` verilerini uygulayın.

### 3. Veri Akışı (Ingestion) Hattını Çalıştırma

```zsh
# 1) CISA Known Exploited Vulnerabilities kataloğunu çek
uv run python -u -m app.ingestion.cisa_kev

# 2) Güncel NVD CVE kayıtlarını çek (ör. son 7 gün)
uv run python -u -m app.ingestion.nvd_client --days 7

# 3) KEV kayıtlarını ve envanter ürünlerini NVD CVSS/CPE verileriyle zenginleştir
uv run python -u -m app.ingestion.nvd_enricher

# 4) Eksik kayıtlar için yerel vektör embedding'lerini üret
uv run python -u -m app.ingestion.embedder
```

### 4. API ve Operatör Konsolunu Başlatma

```zsh
uv run uvicorn app.main:app --reload --port 8000
```

- **Operatör Konsolu:** `http://127.0.0.1:8000`
- **Swagger / OpenAPI Dokümantasyonu:** `http://127.0.0.1:8000/docs`

### 5. CLI Doğrulama Komutları

```zsh
# Deterministik sürüm eşleştirici kendi testleri
uv run python -m app.retrieval.version_matcher

# PostgreSQL üzerinde doğrudan hybrid retrieval testi
uv run python -m app.retrieval.hybrid_search --query "" --min-cvss 7.0 --limit 10

# Terminalden uçtan uca RAG sorgusu
uv run python -m app.llm.synthesizer "bizim envanterimizdeki sunucuları etkileyen yüksek veya kritik zafiyetler neler?"
```

## API Endpoint'leri

| Metot | Endpoint | Açıklama |
| :--- | :--- | :--- |
| `GET` | `/` | Operatör konsolu arayüzünü (`app/static/index.html`) sunar |
| `GET` | `/health` | Veritabanı durumunu ve kayıt sayılarını (`cves`, `kev`, `assets`) döner |
| `GET` | `/assets` | Kayıtlı iç varlıkları listeler (isteğe bağlı `?environment=production` filtresi) |
| `POST` | `/assets` | Yeni yazılım varlığı ekler (`name`, `vendor`, `product`, `version`, `environment`) |
| `DELETE` | `/assets/{asset_id}` | Verilen ID'ye sahip varlığı siler |
| `POST` | `/ask` | Query parsing, RRF hybrid search, sürüm eşleştirme ve grounded sentez hattını çalıştırır |

## Bilinen Sınırlılıklar ve Tasarım Tercihleri

- **PEP 440 Dışı Sürümleme:** Dağıtım ekleri veya özel sürüm şeması kullanan yazılımlar (ör. `9.3p1`, `1.1.1w`) PEP 440 ile kesin sıralanamadığı için yanlış negatif riskine karşı bilinçli olarak `manual_review` durumuna düşürülür.
- **CPE Vendor Adı Değişiklikleri:** NVD zaman içinde bazı ürünlerin vendor adını değiştirebilir (ör. `nginx:nginx` yerine `f5:nginx`). Envanter kayıtlarının NVD CPE'lerindeki `vendor:product` çiftiyle eşleşmesi gerekir.
- **Yeni Yayınlanan CVE'ler:** NVD'de *"Awaiting Analysis"* aşamasındaki çok güncel kayıtlarda CVSS ve CPE alanları henüz boş olabilir; synthesizer bu eksikleri tahmin etmek yerine `data_limitations` altında raporlar.
- **Yeni Eklenen Varlıklar:** `POST /assets` ile yeni bir ürün eklendiğinde geçmiş NVD kayıtları otomatik çekilmez; ilgili ürünün CVE'lerini indekslemek için `uv run python -u -m app.ingestion.nvd_enricher --assets` ardından `embedder` çalıştırılmalıdır.

[English README](README.md)