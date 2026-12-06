import random                                      # Simülasyonda gerçekçi kaynak IP üretmek için
from typing import Optional                        # İsteğe bağlı (boş olabilen) alanlar için
from fastapi import Query                          # Query parametresi doğrulaması (örn. limit=50)
import os                                          # Ortam değişkeni ve dosya yolu işlemleri
import joblib                                      # Eğitilmiş model ve scaler'ı diskten yüklemek için
import numpy as np                                 # Sayısal dizi (matris) işlemleri
import psycopg2                                    # PostgreSQL sürücüsü
from dotenv import load_dotenv                     # .env okuyucu
from fastapi import FastAPI, HTTPException         # FastAPI ve HTTP hata nesnesi
from fastapi.middleware.cors import CORSMiddleware # Frontend bağlantısı için CORS izni
from pydantic import BaseModel, Field              # Gelen JSON verisini doğrulayan şema sınıfı

load_dotenv()                                      # .env dosyasını belleğe yükle

app = FastAPI(
    title="ML-Network-IDS API",
    description="PostgreSQL ve Random Forest tabanli Ag Saldiri Tespit Sistemi",
    version="1.0.0",
)

# Farklı porttaki Frontend arayüzünün API'ye istek atabilmesi için CORS izni
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Modeli ve StandardScaler'ı sunucu açılırken RAM'e SADECE BİR KEZ yükle
MODEL_DIR = "ml_engine/saved_models"
model = joblib.load(os.path.join(MODEL_DIR, "ids_model.joblib"))
scaler = joblib.load(os.path.join(MODEL_DIR, "scaler.joblib"))
metadata = joblib.load(os.path.join(MODEL_DIR, "metadata.joblib"))
FEATURE_COLUMNS = metadata["feature_columns"]


# POST /predict ucuna dışarıdan gelecek JSON'un zorunlu şeması (Pydantic)
class FlowInput(BaseModel):
    source_ip: str = Field(default="192.168.1.50", description="Istegi atan kaynak IP")
    destination_port: int = Field(..., ge=0, le=65535)   # Port 0–65535 arası olmak zorunda
    flow_duration: int = Field(..., ge=0)
    total_fwd_packets: int = Field(..., ge=0)
    total_bwd_packets: int = Field(..., ge=0)
    fwd_packet_length_mean: float = Field(..., ge=0)
    bwd_packet_length_mean: float = Field(..., ge=0)
    flow_bytes_per_sec: float = Field(..., ge=0)
    flow_packets_per_sec: float = Field(..., ge=0)
    syn_flag_count: int = Field(..., ge=0)
    ack_flag_count: int = Field(..., ge=0)


def get_db_connection():
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=os.getenv("POSTGRES_PORT", "5432"),
        dbname=os.getenv("POSTGRES_DB"),
        user=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD"),
    )


@app.get("/health")
def health_check():
    db_ok = False
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
        conn.close()
        db_ok = True
    except Exception:
        db_ok = False

    model_exists = os.path.exists(os.path.join(MODEL_DIR, "ids_model.joblib"))
    return {
        "status": "ok" if (db_ok and model_exists) else "degraded",
        "database_connected": db_ok,
        "model_ready": model_exists,
    }


# ÖDEVİN KALBİ: Yeni trafiği DB'ye yaz -> ML ile analiz et -> Sonucu DB'ye geri yaz
@app.post("/predict")
def predict_flow(flow: FlowInput):
    # 1. Gelen 10 özelliği eğitimdekiyle birebir aynı sırayla NumPy matrisine çevir
    features = np.array([[getattr(flow, col) for col in FEATURE_COLUMNS]], dtype=float)

    # 2. Eğitimde kaydedilen StandardScaler ile ölçekle (YALNIZCA transform!)
    features_scaled = scaler.transform(features)

    # 3. Random Forest'taki 100 ağacın oy olasılıklarını al
    probs = model.predict_proba(features_scaled)[0]
    best_idx = int(np.argmax(probs))                     # En yüksek oyu alan sınıfın sırası
    predicted_type_id = int(model.classes_[best_idx])    # PostgreSQL'deki gerçek attack_type_id (1..6)
    confidence = float(probs[best_idx])                  # Güven skoru (0.0 - 1.0)

    # 4. İki yönlü veritabanı kaydı (network_flows -> prediction_logs)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # 4a. Canlı gelen akışı network_flows tablosuna kaydet (is_training_data = FALSE)
            cur.execute(
                """
                INSERT INTO network_flows (
                    destination_port, flow_duration, total_fwd_packets, total_bwd_packets,
                    fwd_packet_length_mean, bwd_packet_length_mean, flow_bytes_per_sec,
                    flow_packets_per_sec, syn_flag_count, ack_flag_count, is_training_data
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE)
                RETURNING flow_id;
                """,
                (
                    flow.destination_port, flow.flow_duration, flow.total_fwd_packets,
                    flow.total_bwd_packets, flow.fwd_packet_length_mean, flow.bwd_packet_length_mean,
                    flow.flow_bytes_per_sec, flow.flow_packets_per_sec, flow.syn_flag_count,
                    flow.ack_flag_count,
                ),
            )
            flow_id = cur.fetchone()[0]

            # 4b. ML tahminini prediction_logs tablosuna geri yaz
            cur.execute(
                """
                INSERT INTO prediction_logs (flow_id, predicted_attack_type_id, source_ip, confidence_score)
                VALUES (%s, %s, %s, %s)
                RETURNING prediction_id, analyzed_at;
                """,
                (flow_id, predicted_type_id, flow.source_ip, confidence),
            )
            prediction_id, analyzed_at = cur.fetchone()

            # 4c. İnsan okunabilir isim ve severity bilgisini attack_types'tan çek
            cur.execute(
                "SELECT name, severity, description FROM attack_types WHERE attack_type_id = %s;",
                (predicted_type_id,),
            )
            attack_name, severity, description = cur.fetchone()

        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        conn.close()

    return {
        "prediction_id": prediction_id,
        "flow_id": flow_id,
        "source_ip": flow.source_ip,
        "predicted_attack": attack_name,
        "severity": severity,
        "confidence_score": round(confidence, 4),
        "description": description,
        "analyzed_at": analyzed_at.isoformat(),
    }
# POST /block-ip ucuna gelecek JSON şeması
class BlockIPInput(BaseModel):
    ip_address: str = Field(..., min_length=7, max_length=45)
    reason: str = Field(default="Suspicious attack detected by ML-IDS", max_length=100)
    prediction_id: Optional[int] = None


# 1. CANLI TRAFİK SİMÜLASYONU: DB'den gerçek kayıtları çek -> ML ile analiz et -> prediction_logs'a yaz
@app.post("/simulate")
def simulate_traffic(count: int = Query(default=10, ge=1, le=50)):
    conn = get_db_connection()
    results = []
    try:
        with conn.cursor() as cur:
            # Gerçek CIC-IDS2017 akışlarından rastgele 'count' adet kayıt çek
            cols_sql = ", ".join(FEATURE_COLUMNS)
            cur.execute(
                f"""
                SELECT flow_id, {cols_sql}
                FROM network_flows
                WHERE is_training_data = TRUE
                ORDER BY RANDOM()
                LIMIT %s;
                """,
                (count,),
            )
            rows = cur.fetchall()

            # attack_types sözlüğünü tek sorguda belleğe al (döngüde tekrar sormamak için)
            cur.execute("SELECT attack_type_id, name, severity FROM attack_types;")
            type_info = {r[0]: (r[1], r[2]) for r in cur.fetchall()}

            # Simülasyon için gerçekçi kaynak IP havuzu
            ip_pool = [
                "192.168.1.15", "192.168.1.24", "10.0.0.42",
                "185.220.101.4", "185.220.101.19", "45.155.205.88", "91.134.12.77",
            ]

            for row in rows:
                flow_id = row[0]
                features = np.array([row[1:]], dtype=float)
                features_scaled = scaler.transform(features)

                probs = model.predict_proba(features_scaled)[0]
                best_idx = int(np.argmax(probs))
                pred_type_id = int(model.classes_[best_idx])
                confidence = float(probs[best_idx])
                source_ip = random.choice(ip_pool)

                # Tahmini veritabanına geri yaz
                cur.execute(
                    """
                    INSERT INTO prediction_logs (flow_id, predicted_attack_type_id, source_ip, confidence_score)
                    VALUES (%s, %s, %s, %s)
                    RETURNING prediction_id, analyzed_at;
                    """,
                    (flow_id, pred_type_id, source_ip, confidence),
                )
                pred_id, analyzed_at = cur.fetchone()
                attack_name, severity = type_info[pred_type_id]

                results.append({
                    "prediction_id": pred_id,
                    "flow_id": flow_id,
                    "source_ip": source_ip,
                    "destination_port": row[1],
                    "predicted_attack": attack_name,
                    "severity": severity,
                    "confidence_score": round(confidence, 4),
                    "analyzed_at": analyzed_at.isoformat(),
                })

        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        conn.close()

    return {"simulated_count": len(results), "predictions": results}


# 2. SON ALARMLAR: 4 tabloyu JOIN ederek en yeni analizleri getir (indeks burada çalışır!)
@app.get("/logs")
def get_prediction_logs(limit: int = Query(default=50, ge=1, le=200)):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    pl.prediction_id,
                    pl.flow_id,
                    pl.source_ip,
                    nf.destination_port,
                    nf.flow_packets_per_sec,
                    at.name AS predicted_attack,
                    at.severity,
                    pl.confidence_score,
                    pl.analyzed_at,
                    (bi.blocked_id IS NOT NULL) AS is_blocked
                FROM prediction_logs pl
                JOIN network_flows nf ON pl.flow_id = nf.flow_id
                JOIN attack_types at ON pl.predicted_attack_type_id = at.attack_type_id
                LEFT JOIN blocked_ips bi ON pl.source_ip = bi.ip_address
                ORDER BY pl.analyzed_at DESC
                LIMIT %s;
                """,
                (limit,),
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    return [
        {
            "prediction_id": r[0],
            "flow_id": r[1],
            "source_ip": r[2],
            "destination_port": r[3],
            "flow_packets_per_sec": round(r[4], 2) if r[4] is not None else 0,
            "predicted_attack": r[5],
            "severity": r[6],
            "confidence_score": round(r[7], 4),
            "analyzed_at": r[8].isoformat(),
            "is_blocked": r[9],
        }
        for r in rows
    ]


# 3. METRİKLER & ÖZET KARTLAR: Model puanları + canlı saldırı dağılımı
@app.get("/metrics")
def get_metrics():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT model_name, accuracy, precision_score, recall_score, f1_score, training_sample_count, trained_at
                FROM model_metrics
                ORDER BY trained_at DESC;
                """
            )
            metric_rows = cur.fetchall()

            cur.execute("SELECT COUNT(*) FROM network_flows;")
            total_flows = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM prediction_logs;")
            total_predictions = cur.fetchone()[0]

            cur.execute(
                """
                SELECT at.name, COUNT(*)
                FROM prediction_logs pl
                JOIN attack_types at ON pl.predicted_attack_type_id = at.attack_type_id
                GROUP BY at.name;
                """
            )
            attack_breakdown = dict(cur.fetchall())

            cur.execute("SELECT COUNT(*) FROM blocked_ips;")
            total_blocked = cur.fetchone()[0]
    finally:
        conn.close()

    total_attacks = sum(v for k, v in attack_breakdown.items() if k != "BENIGN")
    return {
        "summary": {
            "total_flows_in_db": total_flows,
            "total_predictions": total_predictions,
            "total_attacks_detected": total_attacks,
            "total_blocked_ips": total_blocked,
            "attack_breakdown": attack_breakdown,
        },
        "models": [
            {
                "model_name": r[0],
                "accuracy": round(r[1], 4),
                "precision_score": round(r[2], 4),
                "recall_score": round(r[3], 4),
                "f1_score": round(r[4], 4),
                "training_sample_count": r[5],
                "trained_at": r[6].isoformat(),
            }
            for r in metric_rows
        ],
    }


# 4. IP ENGELLEME: Saldırgan IP'yi blocked_ips kara listesine ekle
@app.post("/block-ip")
def block_ip(payload: BlockIPInput):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO blocked_ips (ip_address, reason, prediction_id)
                VALUES (%s, %s, %s)
                ON CONFLICT (ip_address) DO NOTHING
                RETURNING blocked_id, blocked_at;
                """,
                (payload.ip_address, payload.reason, payload.prediction_id),
            )
            row = cur.fetchone()
        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        conn.close()

    if row is None:
        return {"status": "already_blocked", "ip_address": payload.ip_address}
    return {
        "status": "blocked",
        "blocked_id": row[0],
        "ip_address": payload.ip_address,
        "blocked_at": row[1].isoformat(),
    }


# 5. KARA LİSTEYİ LİSTELE
@app.get("/blocked-ips")
def get_blocked_ips():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT blocked_id, ip_address, reason, prediction_id, blocked_at
                FROM blocked_ips
                ORDER BY blocked_at DESC;
                """
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    return [
        {
            "blocked_id": r[0],
            "ip_address": r[1],
            "reason": r[2],
            "prediction_id": r[3],
            "blocked_at": r[4].isoformat(),
        }
        for r in rows
    ]