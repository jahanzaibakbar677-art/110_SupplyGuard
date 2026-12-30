# Build from the repository root: docker build -f backend/Dockerfile .
FROM python:3.13-slim-bookworm AS tools
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY ci/install-tools.sh /install-tools.sh
RUN bash /install-tools.sh /opt/tools

FROM python:3.13-slim-bookworm
RUN useradd --system --uid 10001 --create-home supplyguard
WORKDIR /srv/app/backend
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --from=tools /opt/tools /opt/tools
COPY backend/ .
COPY policies/ /srv/app/policies/
RUN mkdir -p /srv/app/workspace /home/supplyguard/cache && chown -R supplyguard /srv/app/workspace /home/supplyguard
ENV SUPPLYGUARD_TOOLS_DIR=/opt/tools \
    SUPPLYGUARD_WORKSPACE_ROOT=/srv/app/workspace \
    SUPPLYGUARD_POLICY_DIR=/srv/app/policies \
    SUPPLYGUARD_TRIVY_CACHE_DIR=/home/supplyguard/cache/trivy \
    SUPPLYGUARD_GRYPE_DB_CACHE_DIR=/home/supplyguard/cache/grype
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health')"
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
