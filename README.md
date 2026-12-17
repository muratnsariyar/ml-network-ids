# ML-Network-IDS — Network Intrusion Detection System & SOC Dashboard

An end-to-end **Machine Learning-Based Network Intrusion Detection System (NIDS)** integrating **PostgreSQL 15**, **Scikit-learn**, **FastAPI**, **Nginx**, and **Docker Compose** with a live bidirectional Database ↔ ML prediction loop.

Instead of reading static CSV files during training or inference, the pipeline stores cleaned **CIC-IDS2017** network flows in a **3NF PostgreSQL** schema, trains models directly from SQL queries, serves real-time flow classification over REST APIs, and writes predictions and IP blocklist actions back to the database for live monitoring in a dark-themed **SOC Control Panel**.

---

## System Architecture

```mermaid
flowchart LR
    UI["SOC Dashboard (Nginx :3000)"] -- "HTTP / REST (JSON)" --> API["FastAPI + Random Forest (:8000)"]
    API -- "SQL Read / Write (psycopg2)" --> DB["PostgreSQL 15 (:5432)"]
    ETL["ETL Seeder (seed.py / COPY)"] -- "218,015 Flows (2.56 s)" --> DB
    DB -- "SQL Train Load (0.55 s)" --> ML["ML Trainer (train.py)"]
    ML -- "Save Model (.joblib) & Metrics" --> API
```

---

## Key Engineering Highlights & Measured Benchmarks

### 1. 3NF Relational Database Design & Indexing (`database/init.sql`)
- **5 Normalized Tables:**
  - `attack_types` — Reference dictionary of 6 traffic/attack classes (`BENIGN`, `DDoS`, `PortScan`, `BruteForce`, `WebAttack`, `Other`) with severity levels (`LOW`–`CRITICAL`) to eliminate transitive dependencies (3NF).
  - `network_flows` — 10 NetFlow features (`destination_port`, `flow_duration`, packet counts/means, byte/packet rates, `SYN`/`ACK` flags), `actual_attack_type_id` FK, and `is_training_data` flag.
  - `prediction_logs` — Bidirectional ML output table (`flow_id` with `ON DELETE CASCADE`, `CHECK (confidence_score >= 0 AND confidence_score <= 1)`).
  - `blocked_ips` — SOC blocklist (`ip_address UNIQUE`, `prediction_id` with `ON DELETE SET NULL` so IP bans persist even if a log entry is pruned).
  - `model_metrics` — Stores training/evaluation runs (`accuracy`, `precision_score`, `recall_score`, `f1_score`, `training_sample_count`).
- **4 B-Tree Indexes:** `idx_flows_port`, `idx_flows_attack_type`, `idx_predictions_analyzed_at (DESC)`, and `idx_predictions_flow_id` (explicitly indexing the FK for fast `JOIN`s).

**PostgreSQL Performance (`EXPLAIN ANALYZE` on `WHERE destination_port = 22` across 218,015 rows):**

| Query Plan | Scan Type | Rows Removed by Filter | Execution Time | Speedup |
|---|---|---|---|---|
| Index Disabled | `Seq Scan` | 211,573 | 19.199 ms | 1.0x |
| **B-Tree Indexed (`idx_flows_port`)** | **`Bitmap Index Scan`** | **0** | **4.109 ms** | **~4.7x faster** |

- **Bulk Ingestion (`database/seed.py`):** 218,015 flows loaded via PostgreSQL `COPY FROM STDIN` in **2.56 s**.
- **SQL Training Read (`ml_engine/train.py`):** 218,015 flows fetched directly via SQL into pandas in **0.55–0.73 s**.

---

### 2. Machine Learning Pipeline (`ml_engine/train.py`)
- **Dataset (CIC-IDS2017):** 2,830,743 raw rows across 8 CSV files cleaned (`Inf`/`NaN` removal, header whitespace stripping), mapped from 15 raw labels into 6 classes, and balanced via stratified undersampling while keeping **100%** of minority attacks:
  - `BENIGN`: 100,000 | `DDoS`: 60,000 | `PortScan`: 40,000 | `BruteForce`: 13,832 | `WebAttack`: 2,180 | `Other`: 2,003 (**Total: 218,015 flows**).
- **Preprocessing & Leakage Prevention:** 80/20 stratified split (`174,412` train / `43,603` test, `random_state=42`); `StandardScaler` is fit **only** on `X_train` (`fit_transform`) and applied to `X_test` (`transform`); `class_weight="balanced"` penalizes minority-class misses.

**Model Evaluation on 43,603 Unseen Test Flows:**

| Model | Train Time | Accuracy | Precision (Weighted) | Recall (Weighted) | F1-Score (Weighted) |
|---|---|---|---|---|---|
| `LogisticRegression` | 6.99 s | 0.6958 | 0.8929 | 0.6958 | 0.7257 |
| **`RandomForestClassifier` (100 trees, selected)** | **2.53 s** | **0.9903** | **0.9903** | **0.9903** | **0.9903** |

- **Per-Class Notes (Random Forest, Macro F1: `0.94`):** `DDoS`, `PortScan`, and `BruteForce` achieve `1.00` F1; `Other` achieves `0.90`; `WebAttack` achieves `0.75` (reflecting the realistic boundary between L3/L4 NetFlow statistics and L7 HTTP payload inspection).

---

## REST API Endpoints (`backend/main.py`)

Interactive Swagger UI documentation is auto-generated at `http://localhost:8000/docs`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Verifies PostgreSQL connectivity (`SELECT 1;`) and loaded ML model readiness |
| `POST` | `/predict` | Validates flow JSON (`Pydantic`), scales features, predicts via `predict_proba`, inserts into `network_flows` (`RETURNING flow_id`) & `prediction_logs` |
| `POST` | `/simulate?count=10` | Samples real flows from PostgreSQL, runs live inference, and writes results back to `prediction_logs` |
| `GET` | `/logs?limit=50` | Joins `prediction_logs`, `network_flows`, `attack_types`, and `blocked_ips` (`LEFT JOIN`) ordered by `analyzed_at DESC` |
| `GET` | `/metrics` | Returns DB summary counts, live attack breakdown, and `model_metrics` history |
| `POST` | `/block-ip` | Adds an attacker IP to `blocked_ips` (`ON CONFLICT DO NOTHING`) |
| `GET` | `/blocked-ips` | Lists all blocked IP addresses with linked `prediction_id` audit trail |

---

## Quick Start (Docker Compose)

```bash
git clone https://github.com/muratnsariyar/ml-network-ids.git
cd ml-network-ids
cp .env.example .env
docker compose up --build -d
```

- **SOC Control Panel:** `http://localhost:3000`
- **Swagger UI (API Docs):** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

**Automatic Initialization:** On first startup, `backend/entrypoint.sh` automatically seeds PostgreSQL from the bundled 5,000-row `data_sample/sample_flows.csv` and trains the model if `ml_engine/saved_models/ids_model.joblib` is not present.
To train on the full 218K-row dataset locally, download the [CIC-IDS2017 CSV dataset on Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset), place the 8 CSV files into `data/`, and re-run `database/seed.py` and `ml_engine/train.py`.

---

## Project Structure

```text
ml-network-ids/
├── backend/
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── main.py
├── data_sample/
│   └── sample_flows.csv
├── database/
│   ├── init.sql
│   ├── inspect_data.py
│   └── seed.py
├── frontend/
│   ├── Dockerfile
│   └── index.html
├── ml_engine/
│   └── train.py
├── .dockerignore
├── .env.example
├── .gitignore
├── docker-compose.yml
└── requirements.txt
```

---

## Future Roadmap

- **API Security:** Add `X-API-Key` authentication for external NetFlow agents and JWT login for the SOC dashboard behind an Nginx HTTPS reverse proxy.
- **L7 Payload Inspection:** Pair NetFlow detection with a Web Application Firewall (WAF) ruleset to improve `WebAttack` (SQLi/XSS) recall.
- **Streaming Ingestion:** Introduce an async message broker (Kafka / RabbitMQ) between traffic collectors and FastAPI workers for high-throughput environments.
