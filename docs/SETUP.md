# Local setup and troubleshooting

## Without Docker (Linux or WSL)

The worker needs Linux or macOS (process groups); on Windows use WSL or Docker.

    python -m venv .venv && . .venv/bin/activate
    pip install -r backend/requirements-dev.txt
    bash ci/install-tools.sh "$HOME/.supplyguard-tools"
    export SUPPLYGUARD_TOOLS_DIR="$HOME/.supplyguard-tools"
    createuser supplyguard; createdb -O supplyguard supplyguard; createdb -O supplyguard supplyguard_test
    export SUPPLYGUARD_DATABASE_URL=postgresql+psycopg://supplyguard:PASSWORD@localhost/supplyguard
    export SUPPLYGUARD_JWT_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
    cd backend && alembic upgrade head && python -m app.cli create-user admin
    uvicorn app.main:app --reload

    cd frontend && npm ci && npm run dev     # http://localhost:5173

Run the worker separately with `SUPPLYGUARD_RUN_WORKER=false` and `python -m app.cli worker`.

Full demonstration (empty database, scanners and Docker required):
`SUPPLYGUARD_DATABASE_URL=... python scripts/e2e_demo.py` writes `demo-output/e2e.json`.

Demo data: `SUPPLYGUARD_PASSWORD=... python scripts/seed_demo.py admin workspace`

## Tests

    cd backend && SUPPLYGUARD_TEST_DATABASE_URL=... pytest   # this database is wiped
    opa test policies -v
    cd frontend && npm test

Integration tests show `NOT RUN` skips when a binary is missing; `pytest -rs` lists them.

## Troubleshooting

| Symptom | Cause |
|---|---|
| API exits: JWT secret | set 32+ characters |
| Scan `not_run` | tool missing or vulnerability database unreachable; read the scan error |
| Scan stays `queued` | no worker: `SUPPLYGUARD_RUN_WORKER=false` without `python -m app.cli worker` |
| `path does not exist` | files go in `workspace/<project key>/` |
| Signing returns 503 | `SUPPLYGUARD_COSIGN_KEY` not set (compose does not set it) |
| Gate shows `stale_scan` | rescan the commit or artifact being released |
| Login returns 429 | five failures; wait five minutes |
| Scanner cannot write in compose | caches belong in the `scanner-cache` volume |
