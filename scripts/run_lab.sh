#!/usr/bin/env sh
set -eu
echo "Starting AegisCloud Zero-Trust Lab on http://127.0.0.1:8003 ..."
exec uvicorn app.main:app --host 127.0.0.1 --port 8003
