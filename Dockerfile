FROM python:3.12-alpine

ARG BUILD_REVISION=local

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CORTEX_ENV_FILE=/data/.env \
    HEALTHCHECK_TEMPLATE=/app/healthcheck_template.html \
    HOST=0.0.0.0 \
    OPEN_BROWSER=0 \
    BUILD_REVISION=${BUILD_REVISION}

WORKDIR /app

RUN apk add --no-cache ca-certificates \
    && addgroup -S app \
    && adduser -S -G app app \
    && mkdir -p /data /app/out \
    && chown -R app:app /data /app

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=app:app app/ /app/

USER app

EXPOSE 8765

CMD ["python", "app.py"]
