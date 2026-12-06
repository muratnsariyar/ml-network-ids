#!/bin/sh
set -e

echo "1/3 Veritabani kontrol ediliyor (seed.py)..."
python database/seed.py

if [ ! -f "ml_engine/saved_models/ids_model.joblib" ]; then
  echo "2/3 Model bulunamadi, egitiliyor (train.py)..."
  python ml_engine/train.py
else
  echo "2/3 Egitilmis model hazir, atlandi."
fi

echo "3/3 FastAPI sunucusu baslatiliyor..."
exec uvicorn backend.main:app --host 0.0.0.0 --port 8000