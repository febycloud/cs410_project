#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
  printf '%s\n' 'Install Node.js and npm, then rerun deploy.sh. See README.md.' >&2
  exit 1
fi

if ! node -e '
  const [major, minor] = process.versions.node.split(".").map(Number);
  const supported = (major === 20 && minor >= 19) || (major === 22 && minor >= 12) || major > 22;
  process.exit(supported ? 0 : 1);
'; then
  printf 'Node.js %s is unsupported. Use Node.js 20.19+ (20.x) or 22.12+.\n' "$(node --version)" >&2
  exit 1
fi

backend_python=${BACKEND_PYTHON:-"$PWD/.venv/bin/python"}
if [[ -z ${BACKEND_PYTHON:-} && ! -x "$backend_python" ]]; then
  if ! command -v python3 >/dev/null; then
    printf '%s\n' 'Install Python 3.13 or set BACKEND_PYTHON to an existing virtual environment.' >&2
    exit 1
  fi
  printf '%s\n' 'Creating .venv for the backend…'
  if ! python3 -m venv .venv; then
    printf '%s\n' 'Unable to create .venv. On Debian or Ubuntu, check that python3-venv is installed.' >&2
    exit 1
  fi
fi

if ! command -v "$backend_python" >/dev/null 2>&1 ||
  ! "$backend_python" -m pip --version >/dev/null 2>&1; then
  printf '%s\n' 'The backend Python executable must exist and have pip. Check .venv or BACKEND_PYTHON.' >&2
  exit 1
fi

# pip reuses installed packages that already satisfy these requirements.
printf '%s\n' 'Checking backend dependencies…'
"$backend_python" -m pip --disable-pip-version-check install --quiet -r requirements.txt

(
  cd frontend
  npm ci --include=dev
  # The deployed UI and API share one origin, even if .env.local sets a dev URL.
  VITE_API_BASE_URL=/api npm run build
)

exec "$backend_python" -m uvicorn src.api.webapp:app \
  --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
