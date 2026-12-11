FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN mkdir -p /data

ENV MERCHANT_DB_PATH=/data/merchant_orders.db
ENV ISO_ORCHESTRATOR_URL=https://iso-orchestrator:8002
ENV MINI_SIEM_URL=http://mini-siem:8004

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
