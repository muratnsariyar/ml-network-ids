import os
import time
import joblib
import numpy as np
import pandas as pd
import psycopg2
from dotenv import load_dotenv
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

load_dotenv()

FEATURE_COLUMNS = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "syn_flag_count",
    "ack_flag_count",
]


def get_db_connection():
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=os.getenv("POSTGRES_PORT", "5432"),
        dbname=os.getenv("POSTGRES_DB"),
        user=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD"),
    )


def load_data_from_db():
    t0 = time.time()
    conn = get_db_connection()
    try:
        cols_sql = ", ".join(FEATURE_COLUMNS)
        query = f"""
            SELECT {cols_sql}, actual_attack_type_id
            FROM network_flows
            WHERE is_training_data = TRUE
              AND actual_attack_type_id IS NOT NULL;
        """
        with conn.cursor() as cur:
            cur.execute(query)
            rows = cur.fetchall()

            cur.execute("SELECT attack_type_id, name FROM attack_types ORDER BY attack_type_id;")
            id_to_name = dict(cur.fetchall())
    finally:
        conn.close()

    df = pd.DataFrame(rows, columns=FEATURE_COLUMNS + ["target"])
    elapsed = time.time() - t0
    print(f"PostgreSQL'den {len(df)} satir {elapsed:.2f} saniyede cekildi.")
    return df, id_to_name


def preprocess_data(df: pd.DataFrame):
    df = df.replace([np.inf, -np.inf], np.nan).dropna()

    X = df[FEATURE_COLUMNS].values
    y = df["target"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    return X_train_scaled, X_test_scaled, y_train, y_test, scaler


def save_metrics_to_db(model_name, accuracy, precision, recall, f1, sample_count):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO model_metrics
                    (model_name, accuracy, precision_score, recall_score, f1_score, training_sample_count)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                (model_name, float(accuracy), float(precision), float(recall), float(f1), int(sample_count)),
            )
        conn.commit()
    finally:
        conn.close()


def train_and_evaluate():
    df, id_to_name = load_data_from_db()
    X_train, X_test, y_train, y_test, scaler = preprocess_data(df)

    models = {
        "LogisticRegression": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=42
        ),
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=100, class_weight="balanced", n_jobs=-1, random_state=42
        ),
    }

    best_model = None
    best_name = None
    best_f1 = -1.0

    class_ids = sorted(id_to_name.keys())
    target_names = [id_to_name[i] for i in class_ids]

    for name, model in models.items():
        print(f"\n--- {name} egitiliyor ---")
        t0 = time.time()
        model.fit(X_train, y_train)
        train_sec = time.time() - t0

        y_pred = model.predict(X_test)

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
        rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
        f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)

        print(f"Egitim suresi : {train_sec:.2f} sn")
        print(f"Accuracy      : {acc:.4f}")
        print(f"Precision     : {prec:.4f}")
        print(f"Recall        : {rec:.4f}")
        print(f"F1-Score      : {f1:.4f}")
        print("\nSinif Bazli Rapor:")
        print(classification_report(y_test, y_pred, labels=class_ids, target_names=target_names, zero_division=0))

        save_metrics_to_db(name, acc, prec, rec, f1, len(X_train))

        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_model = model

    os.makedirs("ml_engine/saved_models", exist_ok=True)
    joblib.dump(best_model, "ml_engine/saved_models/ids_model.joblib")
    joblib.dump(scaler, "ml_engine/saved_models/scaler.joblib")
    joblib.dump(
        {"id_to_name": id_to_name, "feature_columns": FEATURE_COLUMNS, "model_name": best_name},
        "ml_engine/saved_models/metadata.joblib",
    )
    print(f"\nKazanan model kaydedildi: {best_name} (F1={best_f1:.4f}) -> ml_engine/saved_models/")


if __name__ == "__main__":
    train_and_evaluate()