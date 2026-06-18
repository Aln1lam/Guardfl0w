FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GUARDFLOW_UPSTREAM_URL=http://host.docker.internal:8080 \
    GUARDFLOW_PROXY_URL=http://127.0.0.1:8000 \
    GUARDFLOW_DASHBOARD_URL=http://127.0.0.1:8001

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code and static observability dashboard (GET / + /frontend/*).
COPY engine/ engine/
COPY proxy/ proxy/
COPY dashboard/ dashboard/
COPY config.yaml config.yaml
COPY frontend/ frontend/

EXPOSE 8000 8001

CMD ["uvicorn", "proxy.main:app", "--host", "0.0.0.0", "--port", "8000"]
