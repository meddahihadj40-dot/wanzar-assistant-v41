FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY WANZAR_ASSISTANT_v4_1.html .

ENV HOST=0.0.0.0
ENV PORT=8000
ENV DB_PATH=/data/wanzar.db

RUN mkdir -p /data

EXPOSE 8000

CMD ["sh", "-c", "uvicorn main:app --host ${HOST} --port ${PORT} --ws-ping-interval 20 --ws-ping-timeout 20"]
