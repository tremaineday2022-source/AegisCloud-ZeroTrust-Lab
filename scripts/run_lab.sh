#!/usr/bin/env sh
set -eu
PORT="${PORT:-8004}"
echo "Starting AegisCloud Zero-Trust Lab (AegisCitadel) on http://127.0.0.1:${PORT} ..."
exec uvicorn app.main:app --host 127.0.0.1 --port "${PORT}"
