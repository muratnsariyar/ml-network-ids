FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY database/ ./database/
COPY data_sample/ ./data_sample/
COPY ml_engine/ ./ml_engine/
COPY backend/ ./backend/

EXPOSE 8000

CMD ["sh", "backend/entrypoint.sh"]
