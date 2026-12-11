FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
# 層1：アプリが書き込めるのはアップロード領域だけ。配信スクリプトはこのコンテナに置かない
RUN mkdir -p /srv/uploads && chown appuser:appuser /srv/uploads && chown -R root:root /app && chmod -R a-w /app

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
