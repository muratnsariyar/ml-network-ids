import glob
import io
import os
import time
import numpy as np
import pandas as pd
import psycopg2
from dotenv import load_dotenv

load_dotenv()

COLUMN_MAP = {
    "Destination Port": "destination_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Bwd Packet Length Mean": "bwd_packet_length_mean",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "Label": "raw_label",
}

CLASS_LIMITS = {
    "BENIGN": 100_000,
    "DDoS": 60_000,
    "PortScan": 40_000,
    "BruteForce": None,
    "WebAttack": None,
    "Other": None,
}

INT_COLUMNS = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "syn_flag_count",
    "ack_flag_count",
    "actual_attack_type_id",
]

DB_COLUMNS = [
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
    "actual_attack_type_id",
]


def map_label(raw_label: str) -> str:
    label = str(raw_label).strip()
    if label == "BENIGN":
        return "BENIGN"
    if label == "DDoS" or label.startswith("DoS"):
        return "DDoS"
    if label == "PortScan":
        return "PortScan"
    if "Patator" in label:
        return "BruteForce"
    if label.startswith("Web Attack"):
        return "WebAttack"
    return "Other"


def load_and_clean_csvs(data_dir: str = "data") -> pd.DataFrame:
    csv_files = sorted(glob.glob(f"{data_dir}/*.csv"))
    if not csv_files:
        sample_path = "data_sample/sample_flows.csv"
        if os.path.exists(sample_path):
            print(f"Tam veri bulunamadi, ornek veri kullaniliyor: {sample_path}")
            return pd.read_csv(sample_path)
        raise FileNotFoundError("data/ klasorunde CSV ve data_sample/sample_flows.csv bulunamadi.")

    frames = []
    for path in csv_files:
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip()
        df = df[list(COLUMN_MAP.keys())].rename(columns=COLUMN_MAP)
        frames.append(df)

    full_df = pd.concat(frames, ignore_index=True)
    full_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    full_df.dropna(inplace=True)

    full_df["attack_name"] = full_df["raw_label"].apply(map_label)
    full_df.drop(columns=["raw_label"], inplace=True)

    sampled = []
    for attack_name, group in full_df.groupby("attack_name"):
        limit = CLASS_LIMITS.get(attack_name)
        if limit is not None and len(group) > limit:
            group = group.sample(n=limit, random_state=42)
        sampled.append(group)

    result = pd.concat(sampled, ignore_index=True)
    return result.sample(frac=1, random_state=42).reset_index(drop=True)


def save_sample_csv(df: pd.DataFrame, sample_size: int = 5000) -> None:
    os.makedirs("data_sample", exist_ok=True)
    sample_path = "data_sample/sample_flows.csv"
    if not os.path.exists(sample_path):
        sample_df = df.sample(n=min(sample_size, len(df)), random_state=42)
        sample_df.to_csv(sample_path, index=False)
        print(f"Ornek CSV olusturuldu: {sample_path} ({len(sample_df)} satir)")


def get_db_connection():
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=os.getenv("POSTGRES_PORT", "5432"),
        dbname=os.getenv("POSTGRES_DB"),
        user=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD"),
    )


def seed_database() -> None:
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM network_flows WHERE is_training_data = TRUE;")
            existing = cur.fetchone()[0]
            if existing > 0:
                print(f"network_flows zaten dolu ({existing} satir). Tekrar eklenmedi.")
                return

            cur.execute("SELECT name, attack_type_id FROM attack_types;")
            attack_map = dict(cur.fetchall())

        df = load_and_clean_csvs()
        save_sample_csv(df)

        df["actual_attack_type_id"] = df["attack_name"].map(attack_map)
        for col in INT_COLUMNS:
            df[col] = df[col].astype(np.int64)

        buffer = io.StringIO()
        df[DB_COLUMNS].to_csv(buffer, index=False, header=False)
        buffer.seek(0)

        t0 = time.time()
        with conn.cursor() as cur:
            cols_sql = ", ".join(DB_COLUMNS)
            cur.copy_expert(
                f"COPY network_flows ({cols_sql}) FROM STDIN WITH (FORMAT CSV)",
                buffer,
            )
        conn.commit()
        elapsed = time.time() - t0
        print(f"PostgreSQL'e {len(df)} satir {elapsed:.2f} saniyede aktarildi.")
    finally:
        conn.close()


if __name__ == "__main__":
    seed_database()