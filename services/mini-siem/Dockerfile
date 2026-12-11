FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN mkdir -p /data

ENV SIEM_EVENTS_PATH=/data/siem_events.jsonl
ENV SIEM_ALERTS_PATH=/data/siem_alerts.jsonl

EXPOSE 8004

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8004"]
