
CREATE TABLE IF NOT EXISTS attack_types (
    attack_type_id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT
);

CREATE TABLE IF NOT EXISTS network_flows (
flow_id SERIAL PRIMARY KEY , 
destination_port INT NOT NULL,
flow_duration BIGINT , 
total_fwd_packets INT , 
total_bwd_packets INT , 
fwd_packet_length_mean DOUBLE PRECISION ,
bwd_packet_length_mean DOUBLE PRECISION , 
flow_bytes_per_sec DOUBLE PRECISION ,
flow_packets_per_sec DOUBLE PRECISION , 
syn_flag_count INT ,
ack_flag_count INT ,
actual_attack_type_id INT REFERENCES attack_types(attack_type_id),
is_training_data BOOLEAN DEFAULT TRUE ,
created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP 
);

CREATE TABLE IF NOT EXISTS prediction_logs ( 
prediction_id SERIAL PRIMARY KEY ,
flow_id INT NOT NULL REFERENCES network_flows(flow_id) ON DELETE CASCADE ,
predicted_attack_type_id INT NOT NULL REFERENCES attack_types(attack_type_id), --fk
source_ip VARCHAR(45) ,
confidence_score DOUBLE PRECISION NOT NULL CHECK (confidence_score >= 0 AND confidence_score <= 1) ,
analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP 
);

CREATE TABLE IF NOT EXISTS blocked_ips ( 
blocked_id SERIAL PRIMARY KEY , 
ip_address VARCHAR (45) UNIQUE NOT NULL , 
reason VARCHAR(100), 
prediction_id INT REFERENCES prediction_logs(prediction_id) ON DELETE SET NULL, --FK
blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS model_metrics ( 
metric_id SERIAL PRIMARY KEY ,
model_name VARCHAR (100) NOT NULL,
accuracy DOUBLE PRECISION NOT NULL,
precision_score DOUBLE PRECISION NOT NULL,
recall_score DOUBLE PRECISION NOT NULL,
f1_score DOUBLE PRECISION NOT NULL,
training_sample_count INT ,
trained_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP 
);


CREATE INDEX IF NOT EXISTS idx_flows_port ON network_flows(destination_port);
CREATE INDEX IF NOT EXISTS idx_flows_attack_type ON network_flows(actual_attack_type_id);
CREATE INDEX IF NOT EXISTS idx_predictions_analyzed_at ON prediction_logs(analyzed_at DESC);
CREATE INDEX IF NOT EXISTS idx_predictions_flow_id ON prediction_logs(flow_id);

INSERT INTO attack_types (name, severity, description) VALUES
    ('BENIGN', 'LOW', 'Normal, zararsiz ag trafigi'),
    ('DDoS', 'CRITICAL', 'Hizmet engelleme (DDoS) saldirisi'),
    ('PortScan', 'MEDIUM', 'Acik port kesif ve tarama saldirisi'),
    ('BruteForce', 'HIGH', 'Ardisik sifre deneme saldirisi'),
    ('WebAttack', 'HIGH', 'Web uygulamasi saldirisi (SQLi, XSS vb.)'),
    ('Other', 'MEDIUM', 'Diger olagandisi saldiri turleri')
ON CONFLICT (name) DO NOTHING;
