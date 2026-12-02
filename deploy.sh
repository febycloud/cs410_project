#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

backend_python=${BACKEND_PYTHON:-"$PWD/.venv/bin/python"}
if ! command -v "$backend_python" >/dev/null 2>&1 ||
  ! "$backend_python" -c 'import uvicorn' >/dev/null 2>&1; then
  printf '%s\n' 'Set up the Python environment from README.md, or set BACKEND_PYTHON to its Python executable.' >&2
  exit 1
fi

if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
  printf '%s\n' 'Install Node.js and npm as described in README.md.' >&2
  exit 1
fi

(
  cd frontend
  npm ci --include=dev
  # The deployed UI and API share one origin, even if .env.local sets a dev URL.
  VITE_API_BASE_URL=/api npm run build
)

exec "$backend_python" -m uvicorn src.api.webapp:app \
  --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
