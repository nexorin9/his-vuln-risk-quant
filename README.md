# HIS 漏洞风险量化引擎

> 输入 CVE 列表 + 医院资产清单，结合 CVSS 评分和业务影响权重，输出分系统量化风险报告和等保合规文档。

**目标岗位**：信息科（等保合规、漏洞管理）、科主任（决策参考）

**触发场景**：信息科收到 CVE 公告后量化风险并生成等保合规说明

---

## 核心功能

- **CVE 采集适配层**：NVD（美国国家漏洞数据库）+ CNNVD（中国国家漏洞数据库），支持本地 CSV 缓存与增量更新
- **量化风险引擎**：CVSS × 业务影响权重 × 暴露时长 → 分系统风险分与优先级排序（确定性规则引擎，无需 LLM）
- **等保合规文档生成器**：将结构化风险结论转换为等保 2.0 格式 Markdown（可选 LLM 文案润色，降级路径完备）
- **报告导出器**：JSON / HTML（可打印）/ CSV / Markdown 四种格式
- **REST API + CLI 双入口**：支持 curl / Python SDK / Typer CLI 多种调用方式
- **审计日志层**：JSONL 格式，每次 API/CLI 调用全程留痕

---

## 目录结构

```
his-vuln-risk-quant/
├── src/                    # 源代码
│   ├── models/             # 数据模型（CVE、资产、风险）
│   ├── engine/             # 量化风险引擎 + 等保合规生成器
│   ├── adapters/           # NVD / CNNVD 适配器 + 资产解析器
│   ├── report/             # 报告导出器（JSON / HTML / CSV）
│   ├── api/                # FastAPI 路由
│   ├── audit/              # 审计日志
│   └── main.py             # FastAPI 入口
├── data/                   # 样例数据
│   ├── sample_cve_list.json
│   ├── sample_asset_inventory.json
│   └── sample_patch_plan.json
├── templates/               # HTML 报告 Jinja2 模板
├── tests/                   # 测试套件
├── config.yaml              # 配置文件
├── .env.example             # 环境变量模板
├── requirements.txt         # 依赖清单
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## 快速启动

### 环境要求

- Python 3.11+
- pip

### 安装

```bash
# 克隆项目
git clone <repo-url>
cd his-vuln-risk-quant

# 安装依赖
pip install -r requirements.txt
```

### 配置

```bash
# 复制环境变量模板并填入真实密钥（可选，未填入时自动降级）
cp .env.example .env

# 编辑 config.yaml 调整业务影响权重和 CVSS 阈值
vi config.yaml
```

### CLI 使用

```bash
# 量化风险（JSON 输入）
python -m src.cli quantify --cve data/sample_cve_list.json --assets data/sample_asset_inventory.json --output /tmp/risk_report.json

# 查看历史报告
python -m src.cli report <report_id>

# 导出报告（HTML / CSV / JSON / MD）
python -m src.cli export --report-id <report_id> --format html --output /tmp/report.html
```

### API 启动

```bash
# 启动 FastAPI 服务
uvicorn src.main:app --host 0.0.0.0 --port 8000

# 或使用 Docker
docker-compose up -d
```

### API 调用示例

```bash
# 健康检查
curl http://localhost:8000/health

# 量化风险
curl -X POST http://localhost:8000/quantify \
  -H "Content-Type: application/json" \
  -d '{
    "cve_list": [
      {"cve_id": "CVE-2024-0001", "cvss_base_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "published_date": "2024-01-15", "affected_component": "HIS门诊", "description": "SQL注入漏洞"},
      {"cve_id": "CVE-2024-0002", "cvss_base_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "published_date": "2024-02-20", "affected_component": "LIS检验", "description": "信息泄露漏洞"}
    ],
    "assets": [
      {"subsystem": "HIS门诊", "deployment_location": "门诊楼机房", "business_weight": 0.9, "asset_id": "ASSET-001"},
      {"subsystem": "HIS住院", "deployment_location": "住院楼机房", "business_weight": 1.0, "asset_id": "ASSET-002"},
      {"subsystem": "LIS", "deployment_location": "检验科", "business_weight": 0.7, "asset_id": "ASSET-003"},
      {"subsystem": "PACS", "deployment_location": "放射科", "business_weight": 0.6, "asset_id": "ASSET-004"},
      {"subsystem": "电子病历", "deployment_location": "全院", "business_weight": 0.95, "asset_id": "ASSET-005"},
      {"subsystem": "医保结算", "deployment_location": "医保办", "business_weight": 0.85, "asset_id": "ASSET-006"}
    ]
  }'
```

---

## 部署

### Docker 部署（推荐）

```bash
docker-compose up -d
curl http://localhost:8000/health
```

### 源码部署

```bash
pip install -r requirements.txt
export LOG_LEVEL=INFO
export HOST=0.0.0.0
export PORT=8000
uvicorn src.main:app --host $HOST --port $PORT
```

---

## 配置说明

### config.yaml

```yaml
cvss_thresholds:
  high: 7.0    # 高危阈值
  medium: 4.0   # 中危阈值

business_weights:
  HIS门诊: 0.9
  HIS住院: 1.0
  LIS: 0.7
  PACS: 0.6
  电子病历: 0.95
  医保结算: 0.85

exposure_coefficient:
  days_0_30: 1.0    # 暴露 0-30 天
  days_31_90: 1.2   # 暴露 31-90 天
  days_91_plus: 1.5 # 暴露 91 天以上
```

### 环境变量 (.env)

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `NVD_API_KEY` | NVD API 密钥（可选，未填入使用本地缓存） | - |
| `CNNVD_API_KEY` | CNNVD API 密钥（可选，未填入使用本地缓存） | - |
| `LLM_API_KEY` | LLM API 密钥（可选，未填入降级为纯模板） | - |
| `API_KEY` | API 访问密钥（可选，用于认证） | - |
| `LOG_LEVEL` | 日志级别 | INFO |
| `HOST` | API 监听地址 | 0.0.0.0 |
| `PORT` | API 监听端口 | 8000 |

### 认证方式

系统支持两种认证方式：

**API Key 认证（默认）**

在 `config.yaml` 或环境变量 `API_KEY` 中配置预共享密钥：

```yaml
api_key: "your-pre-shared-key"
```

或设置环境变量：
```bash
export API_KEY="your-pre-shared-key"
```

调用时在请求头中添加 `X-API-Key`：
```bash
curl http://localhost:8000/quantify \
  -H "X-API-Key: your-pre-shared-key" \
  -H "Content-Type: application/json" \
  -d '{"cves": [...], "assets": [...]}'
```

**JWT 认证（预留接口）**

JWT 认证目前为占位实现，如需启用请：

1. 在 `config.yaml` 中配置 `jwt_secret` 和 `jwt_issuer`
2. 实现 `src/api/auth.py` 中的 `verify_jwt_token` 函数（使用 PyJWT）
3. 在请求头中携带 `Authorization: Bearer <token>`

**豁免路径**

以下端点无需认证：
- `/health` - 健康检查
- `/ready` - 就绪检查
- `/docs` - Swagger 文档
- `/openapi.json` - OpenAPI 规范

---

## 验收示例

**场景**：信息科收到 CVE 公告后量化风险并生成等保合规说明

1. 信息科收到 CVE-2024-0001 漏洞公告
2. 将 CVE 列表（可从 NVD/CNNVD 自动拉取）和本院资产清单导入系统
3. 系统输出分系统量化风险报告：HIS 住院风险分最高（9.8×1.0×1.2=11.76），优先处理
4. 系统生成等保合规文档：说明当前风险为"可接受"或"需处置"，科主任签字后归档
5. 导出 HTML 报告打印存档，或导出 CSV 给医保办做统计

---

## API 文档

启动后访问：http://localhost:8000/docs（Swagger UI）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/health` | GET | 健康检查 |
| `/ready` | GET | 就绪检查（含 NVD/CNNVD 连接性） |
| `/quantify` | POST | 量化风险 + 生成等保文档 |
| `/report/{report_id}` | GET | 获取历史报告 |
| `/reports` | GET | 列出历史报告（分页） |
| `/metrics` | GET | 风险统计摘要 |
| `/stats` | GET | 历史趋势数据 |
| `/trend` | GET | 各子系统风险趋势 |

---

## CLI 命令

| 命令 | 说明 |
|------|------|
| `quantify` | 量化风险 |
| `report` | 查看报告 |
| `export` | 导出报告 |
| `batch quantify` | 批量量化 |
| `config set-weight` | 设置业务权重 |
| `config list-subsystems` | 列出子系统 |
| `config show` | 显示配置 |
| `assets import` | 导入资产清单 |
| `cves import` | 导入 CVE 列表 |
| `schedule` | 定时导出任务管理 |

---

## 技术栈

- **Python 3.11** + **FastAPI** + **Typer** + **Rich**
- **SQLite**：历史报告存储
- **httpx**：HTTP 客户端（NVD / CNNVD API）
- **Pydantic**：数据模型与校验
- **Jinja2**：HTML 报告模板
- **Docker** + **docker-compose**：容器化部署

---

## 注意事项

- NVD / CNNVD API 密钥可通过 https://nvd.nist.gov/developers/api-keys 和 https://www.cnnvd.org.cn/ 申请
- 若未配置 API 密钥，系统自动降级使用本地 CSV 缓存（data/nvd_cache.csv / data/cnnvd_cache.csv）
- LLM 润色功能默认关闭（需配置 LLM_API_KEY），关闭时等保文档仍可正常生成，只是缺少 AI 文案优化
- 所有 CVE 数据和资产数据均使用脱敏样例数据，真实数据请按医院实际情况填入

---

## License

MIT

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
