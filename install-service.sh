#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
project_dir=$(pwd -P)
app_user=$(id -un)
python_path=${BACKEND_PYTHON:-"$project_dir/.venv/bin/python"}
data_root=${DATA_ROOT:-/home/data}
service=cve-cwe.service
unit_path="/etc/systemd/system/$service"

if ! command -v systemctl >/dev/null || [[ "$app_user" == root ]]; then
  printf '%s\n' 'Run bash install-service.sh as your regular user on the Debian VM.' >&2
  exit 1
fi

for path in "$project_dir" "$python_path" "$data_root"; do
  case "$path" in
    /*) ;;
    *) printf '%s\n' 'Use absolute paths for BACKEND_PYTHON and DATA_ROOT.' >&2; exit 1 ;;
  esac
  case "$path" in
    *[[:space:]]*|*%*|*\"*|*\\*)
      printf '%s\n' 'Use paths without whitespace, percent signs, quotes, or backslashes.' >&2
      exit 1
      ;;
  esac
done

if [[ ! -x "$python_path" || ! -r frontend/dist/index.html ]]; then
  printf '%s\n' 'Run bash deploy.sh once to install dependencies and build the frontend, then stop it with Ctrl+C.' >&2
  exit 1
fi

for file in cve_clean.csv cwe_clean.csv cve_cwe_top50.csv; do
  if [[ ! -s "$data_root/processed/$file" || ! -r "$data_root/processed/$file" ]]; then
    printf 'Required search data is missing or unreadable: %s/processed/%s\n' "$data_root" "$file" >&2
    exit 1
  fi
done

if ! systemctl is-active --quiet "$service" &&
  [[ -n $(ss -H -ltn 'sport = :8000') ]]; then
  printf '%s\n' 'Port 8000 is in use. Stop the foreground app with Ctrl+C, then run this script again.' >&2
  exit 1
fi

unit=$(mktemp)
trap 'rm -f -- "$unit"' EXIT

cat > "$unit" <<EOF
[Unit]
Description=CVE-to-CWE web app
After=network.target

[Service]
User=$app_user
WorkingDirectory=$project_dir
Environment="DATA_ROOT=$data_root"
ExecStart=$python_path -m uvicorn src.api.webapp:app --host 127.0.0.1 --port 8000
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

if [[ -e "$unit_path" ]]; then
  if ! cmp -s "$unit" "$unit_path"; then
    printf 'Existing service configuration preserved at %s. Review it, then run sudo systemctl enable --now %s.\n' "$unit_path" "$service" >&2
    exit 1
  fi
else
  sudo install -m 0644 "$unit" "$unit_path"
fi

sudo systemctl daemon-reload
sudo systemctl enable --now "$service"

for ((attempt = 0; attempt < 20; attempt++)); do
  if systemctl is-active --quiet "$service" &&
    curl --noproxy '*' --fail --silent --max-time 2 http://127.0.0.1:8000/api/health >/dev/null; then
    printf '%s\n' 'The app is running and enabled at boot. You can close VS Code or disconnect SSH.'
    exit 0
  fi
  sleep 1
done

printf 'The app did not pass its startup check. Run sudo journalctl -u %s -n 50 --no-pager.\n' "$service" >&2
exit 1
