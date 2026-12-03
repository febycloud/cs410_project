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

# Steps whose inputs have not changed since the last successful run are skipped.
# Set DEPLOY_FORCE=1 to reinstall and rebuild everything.
force=${DEPLOY_FORCE:-0}

python_prefix=$("$backend_python" -c 'import sys; print(sys.prefix)')
pip_stamp="$python_prefix/.deploy-requirements.txt"
if [[ $force != 1 && -f "$pip_stamp" ]] && cmp -s requirements.txt "$pip_stamp"; then
  printf '%s\n' 'Backend dependencies unchanged; skipping pip.'
else
  # On Linux, pip's default torch wheel bundles CUDA and several GB of NVIDIA
  # libraries. This app runs on CPU, so install the CPU wheel first unless
  # TORCH_CPU=0 is set. Already-installed torch is left alone.
  if [[ $(uname -s) == Linux && ${TORCH_CPU:-1} != 0 ]] &&
    ! "$backend_python" -c 'import torch' >/dev/null 2>&1; then
    printf '%s\n' 'Installing CPU-only PyTorch…'
    "$backend_python" -m pip --disable-pip-version-check install torch \
      --index-url https://download.pytorch.org/whl/cpu
  fi
  # Progress stays visible so a large download does not look like a hang.
  printf '%s\n' 'Installing backend dependencies…'
  "$backend_python" -m pip --disable-pip-version-check install -r requirements.txt
  cp requirements.txt "$pip_stamp" 2>/dev/null || true
fi

(
  cd frontend

  npm_stamp=node_modules/.deploy-package-lock.json
  if [[ $force != 1 && -f "$npm_stamp" ]] && cmp -s package-lock.json "$npm_stamp"; then
    printf '%s\n' 'Frontend dependencies unchanged; skipping npm ci.'
  else
    npm ci --include=dev
    cp package-lock.json "$npm_stamp"
  fi

  # Vite empties dist/ on every build, so a manual build also removes this stamp.
  build_stamp=dist/.deploy-build
  if [[ $force != 1 && -f "$build_stamp" ]] &&
    [[ -z $(find src index.html package.json package-lock.json vite.config.ts tsconfig.json \
      -newer "$build_stamp" -print -quit) ]]; then
    printf '%s\n' 'Frontend unchanged since last build; skipping npm run build.'
  else
    # The deployed UI and API share one origin, even if .env.local sets a dev URL.
    VITE_API_BASE_URL=/api npm run build
    touch "$build_stamp"
  fi
)

exec "$backend_python" -m uvicorn src.api.webapp:app \
  --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"