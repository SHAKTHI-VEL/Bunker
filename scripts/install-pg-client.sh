#!/usr/bin/env bash
# Install PostgreSQL client tools only (pg_dump, pg_restore, psql), not the server.
# Usage: sudo ./scripts/install-pg-client.sh <major-version>   e.g. 16
# Uses the official PostgreSQL (PGDG) repositories so the version matches your server.
set -euo pipefail

VER="${1:-}"
if [[ ! "$VER" =~ ^[0-9]{2}$ ]]; then
  echo "usage: $0 <major-version, e.g. 16>" >&2
  exit 2
fi

need_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "This step needs root. Re-run with sudo." >&2
    exit 1
  fi
}

if [[ "$(uname)" == "Darwin" ]]; then
  command -v brew >/dev/null || { echo "Homebrew not found: https://brew.sh" >&2; exit 1; }
  brew install "postgresql@${VER}"
  echo "Installed. Add to PATH: $(brew --prefix "postgresql@${VER}")/bin"
  exit 0
fi

[[ -f /etc/os-release ]] || { echo "Cannot detect OS. Use executor.type: docker-sidecar instead." >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/os-release

case "${ID}" in
  ubuntu|debian)
    need_root
    apt-get update
    apt-get install -y postgresql-common
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
    apt-get install -y "postgresql-client-${VER}"
    BIN="/usr/lib/postgresql/${VER}/bin"
    ;;
  rhel|rocky|almalinux|centos|ol)
    need_root
    EL="${VERSION_ID%%.*}"
    dnf install -y "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${EL}-$(uname -m)/pgdg-redhat-repo-latest.noarch.rpm"
    dnf -qy module disable postgresql || true
    dnf install -y "postgresql${VER}"
    BIN="/usr/pgsql-${VER}/bin"
    ;;
  fedora)
    need_root
    dnf install -y "https://download.postgresql.org/pub/repos/yum/reporpms/F-${VERSION_ID}-$(uname -m)/pgdg-fedora-repo-latest.noarch.rpm"
    dnf install -y "postgresql${VER}"
    BIN="/usr/pgsql-${VER}/bin"
    ;;
  alpine)
    need_root
    apk add --no-cache "postgresql${VER}-client"
    BIN="/usr/libexec/postgresql${VER}"
    ;;
  *)
    echo "Unsupported OS '${ID}'. Use executor.type: docker-sidecar (no install needed)." >&2
    exit 1
    ;;
esac

if [[ -x "${BIN}/pg_dump" ]]; then
  echo "Installed PostgreSQL ${VER} client tools in ${BIN}"
  "${BIN}/pg_dump" --version
else
  echo "Installed PostgreSQL ${VER} client tools."
  command -v pg_dump >/dev/null && pg_dump --version || true
fi
echo "bunker finds versioned tool folders automatically; run 'bunker doctor' to confirm."
