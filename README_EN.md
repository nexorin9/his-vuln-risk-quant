# HIS Vulnerability Risk Quantification Engine

> Input CVE list + hospital asset inventory; combine CVSS scores and business impact weights to generate a quantified risk report by subsystem and Equal Protection (等保) compliance documentation.

**Target Roles**: IT Department (Equal Protection compliance, vulnerability management), Department Head (decision reference)

**Trigger Scenario**: IT department quantifies risk and generates Equal Protection compliance documentation after receiving CVE announcements

---

## Core Features

- **CVE Collection Adapter Layer**: NVD (National Vulnerability Database) + CNNVD (China National Vulnerability Database), supports local CSV cache and incremental updates
- **Quantified Risk Engine**: CVSS × Business Impact Weight × Exposure Duration → subsystem risk scores with priority ranking (deterministic rule engine, no LLM required)
- **Equal Protection Compliance Document Generator**: Converts structured risk conclusions into Equal Protection 2.0 format Markdown (optional LLM copywriting polish, complete degradation path)
- **Report Exporter**: JSON / HTML (printable) / CSV / Markdown four formats
- **REST API + CLI Dual Entry**: Supports curl / Python SDK / Typer CLI multiple calling methods
- **Audit Log Layer**: JSONL format, full trace of every API/CLI call

---

## Directory Structure

```
his-vuln-risk-quant/
├── src/                    # Source code
│   ├── models/             # Data models (CVE, Asset, Risk)
│   ├── engine/             # Quantified risk engine + Equal Protection compliance generator
│   ├── adapters/           # NVD / CNNVD adapters + asset parser
│   ├── report/             # Report exporter (JSON / HTML / CSV)
│   ├── api/                # FastAPI routes
│   ├── audit/              # Audit log
│   └── main.py             # FastAPI entry point
├── data/                   # Sample data
│   ├── sample_cve_list.json
│   ├── sample_asset_inventory.json
│   └── sample_patch_plan.json
├── templates/               # HTML report Jinja2 templates
├── tests/                   # Test suite
├── config.yaml              # Configuration file
├── .env.example             # Environment variable template
├── requirements.txt         # Dependencies
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Quick Start

### Environment Requirements

- Python 3.11+
- pip

### Installation

```bash
# Clone the project
git clone <repo-url>
cd his-vuln-risk-quant

# Install dependencies
pip install -r requirements.txt
```

### Configuration

```bash
# Copy environment variable template and fill in real keys (optional, auto-degrades when not set)
cp .env.example .env

# Edit config.yaml to adjust business impact weights and CVSS thresholds
vi config.yaml
```

### CLI Usage

```bash
# Quantify risk (JSON input)
python -m src.cli quantify --cve data/sample_cve_list.json --assets data/sample_asset_inventory.json --output /tmp/risk_report.json

# View historical report
python -m src.cli report <report_id>

# Export report (HTML / CSV / JSON / MD)
python -m src.cli export --report-id <report_id> --format html --output /tmp/report.html
```

### API Startup

```bash
# Start FastAPI service
uvicorn src.main:app --host 0.0.0.0 --port 8000

# Or use Docker
docker-compose up -d
```

### API Call Example

```bash
# Health check
curl http://localhost:8000/health

# Quantify risk
curl -X POST http://localhost:8000/quantify \
  -H "Content-Type: application/json" \
  -d '{
    "cve_list": [
      {"cve_id": "CVE-2024-0001", "cvss_base_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "published_date": "2024-01-15", "affected_component": "HIS Outpatient", "description": "SQL injection vulnerability"},
      {"cve_id": "CVE-2024-0002", "cvss_base_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "published_date": "2024-02-20", "affected_component": "LIS Lab", "description": "Information disclosure vulnerability"}
    ],
    "assets": [
      {"subsystem": "HIS Outpatient", "deployment_location": "Outpatient Building Machine Room", "business_weight": 0.9, "asset_id": "ASSET-001"},
      {"subsystem": "HIS Inpatient", "deployment_location": "Inpatient Building Machine Room", "business_weight": 1.0, "asset_id": "ASSET-002"},
      {"subsystem": "LIS", "deployment_location": "Lab Department", "business_weight": 0.7, "asset_id": "ASSET-003"},
      {"subsystem": "PACS", "deployment_location": "Radiology Department", "business_weight": 0.6, "asset_id": "ASSET-004"},
      {"subsystem": "EMR", "deployment_location": "Hospital-wide", "business_weight": 0.95, "asset_id": "ASSET-005"},
      {"subsystem": "Medical Insurance Settlement", "deployment_location": "Medical Insurance Office", "business_weight": 0.85, "asset_id": "ASSET-006"}
    ]
  }'
```

---

## Deployment

### Docker Deployment (Recommended)

```bash
docker-compose up -d
curl http://localhost:8000/health
```

### Source Deployment

```bash
pip install -r requirements.txt
export LOG_LEVEL=INFO
export HOST=0.0.0.0
export PORT=8000
uvicorn src.main:app --host $HOST --port $PORT
```

---

## Configuration Guide

### config.yaml

```yaml
cvss_thresholds:
  high: 7.0    # High risk threshold
  medium: 4.0   # Medium risk threshold

business_weights:
  HIS Outpatient: 0.9
  HIS Inpatient: 1.0
  LIS: 0.7
  PACS: 0.6
  EMR: 0.95
  Medical Insurance Settlement: 0.85

exposure_coefficient:
  days_0_30: 1.0    # Exposure 0-30 days
  days_31_90: 1.2   # Exposure 31-90 days
  days_91_plus: 1.5 # Exposure 91+ days
```

### Environment Variables (.env)

| Variable | Description | Default |
|------|------|--------|
| `NVD_API_KEY` | NVD API key (optional, uses local cache when not set) | - |
| `CNNVD_API_KEY` | CNNVD API key (optional, uses local cache when not set) | - |
| `LLM_API_KEY` | LLM API key (optional, degrades to pure template when not set) | - |
| `API_KEY` | API access key (optional, for authentication) | - |
| `LOG_LEVEL` | Log level | INFO |
| `HOST` | API listen address | 0.0.0.0 |
| `PORT` | API listen port | 8000 |

### Authentication

The system supports two authentication methods:

**API Key Authentication (Default)**

Configure a pre-shared key in `config.yaml` or environment variable `API_KEY`:

```yaml
api_key: "your-pre-shared-key"
```

Or set environment variable:
```bash
export API_KEY="your-pre-shared-key"
```

Add `X-API-Key` to request header when calling:
```bash
curl http://localhost:8000/quantify \
  -H "X-API-Key: your-pre-shared-key" \
  -H "Content-Type: application/json" \
  -d '{"cves": [...], "assets": [...]}'
```

**JWT Authentication (Reserved Interface)**

JWT authentication is currently a placeholder implementation. To enable:

1. Configure `jwt_secret` and `jwt_issuer` in `config.yaml`
2. Implement `verify_jwt_token` function in `src/api/auth.py` (using PyJWT)
3. Include `Authorization: Bearer <token>` in request header

**Exempt Paths**

The following endpoints do not require authentication:
- `/health` - Health check
- `/ready` - Readiness check
- `/docs` - Swagger documentation
- `/openapi.json` - OpenAPI specification

---

## Acceptance Example

**Scenario**: IT department quantifies risk and generates Equal Protection compliance documentation after receiving CVE announcements

1. IT department receives CVE-2024-0001 vulnerability announcement
2. Import CVE list (auto-fetchable from NVD/CNNVD) and hospital asset inventory into the system
3. System outputs quantified risk report by subsystem: HIS Inpatient has highest risk score (9.8×1.0×1.2=11.76), prioritize processing
4. System generates Equal Protection compliance document: states current risk as "acceptable" or "requires treatment", archived after department head signature
5. Export HTML report for printing and archiving, or export CSV to medical insurance office for statistics

---

## API Documentation

After startup, visit: http://localhost:8000/docs (Swagger UI)

| Endpoint | Method | Description |
|------|------|------|
| `/health` | GET | Health check |
| `/ready` | GET | Readiness check (includes NVD/CNNVD connectivity) |
| `/quantify` | POST | Quantify risk + generate Equal Protection document |
| `/report/{report_id}` | GET | Get historical report |
| `/reports` | GET | List historical reports (paginated) |
| `/metrics` | GET | Risk statistics summary |
| `/stats` | GET | Historical trend data |
| `/trend` | GET | Subsystem risk trends |

---

## CLI Commands

| Command | Description |
|------|------|
| `quantify` | Quantify risk |
| `report` | View report |
| `export` | Export report |
| `batch quantify` | Batch quantification |
| `config set-weight` | Set business weight |
| `config list-subsystems` | List subsystems |
| `config show` | Show configuration |
| `assets import` | Import asset inventory |
| `cves import` | Import CVE list |
| `schedule` | Scheduled export task management |

---

## Tech Stack

- **Python 3.11** + **FastAPI** + **Typer** + **Rich**
- **SQLite**: Historical report storage
- **httpx**: HTTP client (NVD / CNNVD API)
- **Pydantic**: Data models and validation
- **Jinja2**: HTML report templates
- **Docker** + **docker-compose**: Containerized deployment

---

## Notes

- NVD / CNNVD API keys can be applied at https://nvd.nist.gov/developers/api-keys and https://www.cnnvd.org.cn/
- If API keys are not configured, the system automatically degrades to local CSV cache (data/nvd_cache.csv / data/cnnvd_cache.csv)
- LLM polish feature is disabled by default (requires LLM_API_KEY configuration); when disabled, Equal Protection documents are still generated normally, just without AI copywriting optimization
- All CVE data and asset data use desensitized sample data; fill in actual data according to hospital实际情况

---

## License

MIT

---

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
