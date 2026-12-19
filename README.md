# CTI-RAG — Varlık Odaklı Tehdit İstihbaratı ve Zafiyet Triyaj Aracı

> **Durum:** Aktif geliştirme aşamasında (MVP). Aşağıdaki kurulum ve API kullanım akışları hedeflenen son kullanıcı arayüzünü tanımlar.

Her gün yayınlanan yüzlerce CVE kaydı, CISA uyarısı ve teknik güvenlik bülteni arasında hangi açığın gerçekten kendi altyapınızı etkilediğini manuel olarak ayıklamak yüksek operasyonel maliyet ve **alert fatigue** yaratır. **CTI-RAG**, kamuya açık tehdit istihbaratı akışlarını (NVD, CISA KEV ve güvenlik bültenleri) organizasyonun yazılım envanteriyle eşleştirerek doğal dil sorgularını doğrulanabilir, aksiyon alınabilir zafiyet raporlarına dönüştürür.

---

## Ne İşe Yarar?

* **Varlık Odaklı Triyaj (Asset-Aware Triage):** Yalnızca genel CVE araması yapmaz; tanımlı yazılım envanterinizdeki ürün ve sürümleri baz alarak sisteminizi gerçekten ilgilendiren açıkları öne çıkarır, ilgisiz sürümlerden kaynaklanan **false positive** gürültüsünü eler.
* **Aktif İstismar Önceliklendirmesi (KEV Prioritization):** Yalnızca teorik CVSS skoruna odaklanmaz; CISA KEV (Known Exploited Vulnerabilities) kataloğunda yer alan, sahada aktif olarak istismar edilen açıkları ve yama son tarihlerini (due date) önceliklendirir.
* **Doğal Dil ile Hızlı Sorgulama:** Güvenlik ekipleri karmaşık filtre ekranları veya ham JSON dosyaları arasında kaybolmadan Türkçe veya İngilizce doğal dil sorgularıyla (ürün, kritik seviye, tarih aralığı, aktif istismar durumu) saniyeler içinde özet alabilir.
* **Denetlenebilir ve Halüsinasyonsuz Raporlama:** CVE kimliği, CVSS skoru, saldırı vektörü ve resmi çözüm bağlantıları gibi kritik metrikler doğrudan doğrulanmış kaynak kayıtlardan aktarılır; yapay zeka katmanı yalnızca teknik bağlamı özetler ve yama/aksiyon önerisi üretir.

---

## Kullanım Senaryoları

| Rol | Operasyonel Senaryo | CTI-RAG Çıktısı |
|---|---|---|
| **Zafiyet Yönetimi (VM) Mühendisi** | Haftalık yama döngüsü öncesi üretim ortamındaki kritik açıkların listelenmesi | Envanterdeki etkilenen sürümler, CVSS skorları ve resmi yama referansları |
| **SOC Analisti** | Yeni bir zero-day veya CISA KEV uyarısında *"Biz etkileniyor muyuz?"* kontrolü | Dakikalar içinde ilgili varlık eşleşmesi ve öncelikli müdahale özeti |
| **Güvenlik Yöneticisi / Takım Lideri** | Üst yönetime veya yazılım ekiplerine sunulacak aylık risk brifingi | Teknik jargondan arındırılmış yönetici özeti ve öncelik sırası |

---

## Nasıl Kullanılır?

### 1. Ön Koşullar ve Başlatma

Aracı yerel ortamda çalıştırmak için **Docker** (macOS'ta OrbStack veya Docker Desktop), **`uv`** ve iki ücretsiz API anahtarı gerekir:
* **NVD API Key:** Ulusal Zafiyet Veritabanı'ndan yüksek hız sınırıyla veri senkronizasyonu için.
* **Gemini API Key:** Doğal dil sorgularının ayrıştırılması ve yönetici özetlerinin üretilmesi için.

```bash
git clone [https://github.com/tumerk/cti-rag.git](https://github.com/tumerk/cti-rag.git)
cd cti-rag
uv sync

cp .env.example .env
# .env dosyasını açıp GEMINI_API_KEY ve NVD_API_KEY alanlarını doldurun.

docker compose up -d --wait
```

Servis ayağa kalktığında API arayüzünü başlatın:

```bash
uv run uvicorn app.main:app --reload
```

---

### 2. Varlık Envanterini Tanımlama

Aracın yalnızca altyapınızı ilgilendiren zafiyetleri raporlayabilmesi için kullandığınız yazılımları ve sürümlerini envantere kaydetmeniz gerekir.

```bash
curl -X POST http://localhost:8000/api/assets \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Primary OLTP Database",
    "vendor": "postgresql",
    "product": "postgresql",
    "version": "15.4",
    "environment": "production"
  }'
```

Mevcut envanteri listelemek için:

```bash
curl http://localhost:8000/api/assets
```

---

### 3. Tehdit Verilerini Senkronize Etme

Sorgulama yapmadan önce güncel CISA KEV kataloğunu ve NVD zafiyet akışını yerel veritabanına çekin. Senkronizasyon **idempotent** çalışır; tekrar çalıştırıldığında mükerrer kayıt oluşturmaz, yalnızca yeni ve güncellenen zafiyetleri işler.

```bash
curl -X POST http://localhost:8000/api/ingest/sync
```

> **Operasyonel Tavsiye:** İlk kurulumda son 90 günlük zafiyet penceresi çekilir. Günlük kullanımda bu uç noktayı cron veya zamanlanmış görev (scheduled job) ile günde 1–2 kez tetiklemeniz yeterlidir.

---

### 4. İstihbarat Sorgulama

Doğal dilde sorduğunuz soruyu `/api/query` uç noktasına gönderin:

```bash
curl -X POST http://localhost:8000/api/query \
  -H "Content-Type: application/json" \
  -d '{
    "question": "Son 30 günde üretim ortamındaki PostgreSQL altyapımızı etkileyen kritik açıklar neler?"
  }'
```

**Diğer Etkili Sorgu Örnekleri:**
* *"Envanterimizdeki yazılımları etkileyen ve CISA KEV listesinde yer alan aktif istismar edilmiş açıklar hangileri?"*
* *"Son 14 günde Nginx veya OpenSSL için CVSS 7.0 üzeri yayınlanan zafiyetleri ve yama linklerini özetle."*
* *"Üretim ortamında uzaktan kod çalıştırmaya (RCE) yol açabilecek yeni açıklar var mı?"*

**Örnek Çıktı Formatı:**

```json
{
  "matched_count": 1,
  "executive_summary": "Üretim ortamındaki PostgreSQL 15.4 örneğini etkileyen 1 kritik zafiyet tespit edildi. Yetkisiz kod çalıştırma riski taşıdığı için bir sonraki bakım penceresini beklemeden yama planlanmalıdır.",
  "findings": [
    {
      "cve_id": "CVE-202X-XXXXX",
      "affected_asset": "Primary OLTP Database (postgresql 15.4 / production)",
      "cvss_score": 9.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      "is_kev": false,
      "version_check_status": "confirmed",
      "recommended_action": "PostgreSQL 15.x dalındaki en güncel güvenlik sürümüne yükseltin ve ağ erişim kurallarını gözden geçirin.",
      "official_references": [
        "[https://www.postgresql.org/support/security/](https://www.postgresql.org/support/security/)"
      ]
    }
  ]
}
```

Kriterlere uyan etkilenmiş bir varlık yoksa sistem tahmin üretmek yerine doğrudan eşleşme bulunmadığını bildirir.

---

## Operasyonel Sınırlar ve Güvenlik Notları

* **Standart Dışı Sürüm Numaraları:** Bazı üreticiler semantik sürümleme dışına çıkan etiketler (ör. `1.1.1w`, `2024-r1`) kullanır. Sistem bu kayıtları sessizce atlamak yerine `version_check_status: "manual_review"` bayrağıyla işaretleyerek analist kontrolüne sunar.
* **Skorlanmamış Yeni CVE'ler:** Henüz yayınlanmış ve NVD tarafından CVSS puanı atanmamış zafiyetler veri kaybı olmadan saklanır; yalnızca CVSS eşiği içeren sorgularda filtrelenir.
* **Veri Gizliliği:** Bu depo gösterim amacıyla sentetik bir varlık envanteri kullanır. Gerçek bir kurumun gizli altyapı envanteri ile kullanımda, harici ücretsiz LLM API'leri yerine veri eğitimi kapalı kurumsal API katmanı veya tamamen yerel (on-premise) bir model tercih edilmelidir.


-ENGLISH-

# CTI-RAG — Asset-Aware Threat Intelligence & Vulnerability Triage Tool

> **Status:** Active development (MVP). The setup and API workflows below describe the target end-user interface.

Security teams face hundreds of daily CVE disclosures, CISA advisories, and technical bulletins. Manually correlating these feeds against an organization's actual infrastructure creates high operational overhead and **alert fatigue**. **CTI-RAG** ingests public threat intelligence feeds (NVD, CISA KEV, and security advisories), maps them against your software asset inventory, and turns natural-language queries into verifiable, actionable vulnerability reports.

---

## What It Does

* **Asset-Aware Triage:** Goes beyond generic CVE search by matching disclosures against the specific products and versions running in your inventory, filtering out **false positives** from unaffected releases.
* **Active Exploitation Prioritization (KEV):** Moves beyond theoretical CVSS scores alone by prioritizing vulnerabilities listed in the CISA KEV (Known Exploited Vulnerabilities) catalog along with their remediation due dates.
* **Natural-Language Querying:** Lets security teams query by product, severity threshold, timeframe, and active exploitation status in plain English or Turkish without digging through raw JSON feeds or complex filter consoles.
* **Auditable, Hallucination-Resistant Output:** Deterministic fields—CVE IDs, CVSS scores, attack vectors, and official remediation links—are sourced directly from verified feed records. The AI layer is strictly scoped to summarizing technical context and generating remediation guidance.

---

## Use Cases

| Role | Operational Scenario | CTI-RAG Output |
|---|---|---|
| **Vulnerability Management Engineer** | Reviewing critical vulnerabilities affecting production systems before a weekly patch cycle | Matched inventory versions, CVSS scores, and official vendor patch references |
| **SOC Analyst** | Answering *"Are we exposed?"* immediately after a new zero-day or CISA KEV alert drops | Rapid asset correlation and prioritized triage summary |
| **Security Manager / Team Lead** | Preparing a monthly risk briefing for leadership or engineering teams | Concise executive summary and prioritized remediation list |

---

## How to Use

### 1. Prerequisites & Setup

To run the tool locally, you need **Docker** (OrbStack or Docker Desktop on macOS), **`uv`**, and two free API keys:
* **NVD API Key:** Required for higher rate limits when syncing with the National Vulnerability Database.
* **Gemini API Key:** Used for parsing natural-language queries and generating executive summaries.

```bash
git clone [https://github.com/tumerk/cti-rag.git](https://github.com/tumerk/cti-rag.git)
cd cti-rag
uv sync

cp .env.example .env
# Edit .env and add your GEMINI_API_KEY and NVD_API_KEY.

docker compose up -d --wait
```

Once the database container is healthy, start the API server:

```bash
uv run uvicorn app.main:app --reload
```

---

### 2. Register Your Asset Inventory

Register the software and versions deployed across your environment so the tool only surfaces vulnerabilities relevant to your stack.

```bash
curl -X POST http://localhost:8000/api/assets \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Primary OLTP Database",
    "vendor": "postgresql",
    "product": "postgresql",
    "version": "15.4",
    "environment": "production"
  }'
```

List currently tracked assets:

```bash
curl http://localhost:8000/api/assets
```

---

### 3. Sync Threat Intelligence Feeds

Pull the latest CISA KEV catalog and NVD vulnerability records into your local store before querying. Synchronization is **idempotent**—re-running it updates changed records and adds new disclosures without creating duplicates.

```bash
curl -X POST http://localhost:8000/api/ingest/sync
```

> **Operational Tip:** The initial sync fetches the last 90 days of vulnerability disclosures. For ongoing operations, trigger this endpoint 1–2 times daily via cron or a scheduled job.

---

### 4. Query Threat Intelligence

Send a natural-language question to `/api/query`:

```bash
curl -X POST http://localhost:8000/api/query \
  -H "Content-Type: application/json" \
  -d '{
    "question": "What critical vulnerabilities published in the last 30 days affect our production PostgreSQL infrastructure?"
  }'
```

**Additional Example Queries:**
* *"Which vulnerabilities affecting our inventory are currently listed in CISA KEV as actively exploited?"*
* *"Summarize CVSS 7.0+ vulnerabilities and patch links released in the past 14 days for Nginx or OpenSSL."*
* *"Are there any recent remote code execution (RCE) flaws affecting our production stack?"*

**Example Response:**

```json
{
  "matched_count": 1,
  "executive_summary": "1 critical vulnerability was identified affecting PostgreSQL 15.4 in production. Due to remote exploitation risk, patching should be expedited outside the standard maintenance window.",
  "findings": [
    {
      "cve_id": "CVE-202X-XXXXX",
      "affected_asset": "Primary OLTP Database (postgresql 15.4 / production)",
      "cvss_score": 9.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      "is_kev": false,
      "version_check_status": "confirmed",
      "recommended_action": "Upgrade to the latest security release in the PostgreSQL 15.x branch and review network access controls.",
      "official_references": [
        "[https://www.postgresql.org/support/security/](https://www.postgresql.org/support/security/)"
      ]
    }
  ]
}
```

If no tracked assets match the query criteria, the API explicitly reports zero matches instead of speculating.

---

## Operational Boundaries & Security Notes

* **Non-Standard Version Strings:** Some vendors publish non-semantic version identifiers (e.g., `1.1.1w`, `2024-r1`). Rather than silently dropping these records, the tool flags them with `version_check_status: "manual_review"` for analyst verification.
* **Unscored Recent CVEs:** Newly published CVEs awaiting official NVD CVSS scoring are preserved without data loss and excluded only when a query enforces a minimum CVSS threshold.
* **Data Privacy:** This repository ships with a synthetic asset inventory for demonstration purposes. When deploying against a confidential production inventory, switch from free-tier external LLM APIs to an enterprise zero-data-retention tier or a fully on-premise model.


