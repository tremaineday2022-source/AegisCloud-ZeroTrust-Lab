FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TARGET_MODE=vulnerable

RUN useradd --create-home --uid 10002 target && \
    pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.34.0

WORKDIR /app
COPY target_app.py ./

USER target
EXPOSE 8090

CMD ["uvicorn", "target_app:app", "--host", "0.0.0.0", "--port", "8090"]
