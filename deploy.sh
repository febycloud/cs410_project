#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

case "$OSTYPE" in
  msys*|cygwin*|mingw*)
    printf '%s\n' 'Run deploy.sh in a Linux terminal through WSL. In VS Code, open the folder in WSL and use its integrated terminal.' >&2
    exit 1
    ;;
esac

if [[ -z ${DATA_ROOT:-} ]]; then
  if [[ -d "$PWD/data/processed" ]]; then
    DATA_ROOT="$PWD/data"
  else
    DATA_ROOT=/home/data
  fi
fi
export DATA_ROOT

missing_data=()
for file in cve_clean.csv cwe_clean.csv cve_cwe_top50.csv; do
  path="$DATA_ROOT/processed/$file"
  if [[ ! -f "$path" || ! -r "$path" || ! -s "$path" ]]; then
    missing_data+=("$path")
  fi
done
if (( ${#missing_data[@]} > 0 )); then
  printf '%s\n' 'Required search data is missing, unreadable, or empty:' >&2
  printf '  %s\n' "${missing_data[@]}" >&2
  printf '%s\n' 'Use the bundled data directory or set DATA_ROOT to a directory containing processed/.' >&2
  exit 1
fi
printf 'Using search data from %s\n' "$DATA_ROOT"

missing_tools=()
for tool in node npm; do
  if ! command -v "$tool" >/dev/null; then
    missing_tools+=("$tool")
  fi
done

if (( ${#missing_tools[@]} > 0 )); then
  printf 'This terminal cannot find: %s\n' "${missing_tools[*]}" >&2
  if [[ -n ${WSL_DISTRO_NAME:-} || -n ${WSL_INTEROP:-} ]]; then
    printf '%s\n' 'Install or activate Linux Node.js and npm inside this WSL distribution. A Windows installation uses a separate environment.' >&2
  else
    printf '%s\n' 'Install or activate Node.js and npm on the machine running this terminal, then rerun deploy.sh. See README.md.' >&2
  fi
  exit 1
fi

if [[ -n ${WSL_DISTRO_NAME:-} || -n ${WSL_INTEROP:-} ]] &&
  [[ $(node -p 'process.platform') != linux ]]; then
  printf '%s\n' 'This WSL terminal is using Windows Node.js. Install or activate Linux Node.js and npm inside WSL, then rerun deploy.sh.' >&2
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
