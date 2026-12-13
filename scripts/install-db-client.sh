#!/usr/bin/env bash
# Install the client tools bunker needs for one database, not the server.
# Only needed for executor.type: local. docker-exec and kube-exec use the tools
# inside the database's own container. bunker never runs this script: you do.
#
# Usage: sudo ./scripts/install-db-client.sh postgres <major-version>
#        sudo ./scripts/install-db-client.sh mysql|mariadb|mongodb
set -euo pipefail

usage() {
  echo "usage: $0 postgres <major-version, e.g. 16> | mysql | mariadb | mongodb" >&2
  exit 2
}
die() { echo "$*" >&2; exit 1; }
need_root() { [[ "$(id -u)" -eq 0 ]] || die "This step needs root. Re-run with sudo."; }
unsupported() {
  die "No automatic install of the $DB tools for this system (${ID:-unknown}). Use executor.type: docker-exec (no install needed), or install the vendor's packages yourself."
}

DB="${1:-}"
case "$DB" in
  postgres)
    [[ $# -eq 2 ]] || usage
    exec bash "$(dirname "$0")/install-pg-client.sh" "$2"
    ;;
  mysql) TOOLS=(mysqldump mysql) ;;
  mariadb) TOOLS=(mariadb-dump mariadb) ;;
  mongodb) TOOLS=(mongodump mongorestore mongosh) ;;
  *) usage ;;
esac
[[ $# -eq 1 ]] || usage

apt_install() { need_root; apt-get update; apt-get install -y --no-install-recommends "$@"; }

if [[ "$(uname)" == "Darwin" ]]; then
  command -v brew >/dev/null || die "Homebrew not found: https://brew.sh"
  case "$DB" in
    mysql) brew install mysql-client; echo "Add to PATH: $(brew --prefix mysql-client)/bin" ;;
    mariadb) brew install mariadb ;;
    mongodb) brew tap mongodb/brew; brew install mongodb-database-tools mongosh ;;
  esac
  exit 0
fi

[[ -f /etc/os-release ]] || die "Cannot detect OS. Use executor.type: docker-exec instead."
# shellcheck disable=SC1091
. /etc/os-release

case "$DB:$ID" in
  mysql:ubuntu) apt_install mysql-client ;;
  mysql:rhel|mysql:rocky|mysql:almalinux|mysql:centos|mysql:ol) need_root; dnf install -y mysql ;;
  mysql:fedora) need_root; dnf install -y mysql8.4 || dnf install -y community-mysql ;;
  mysql:debian)
    # Debian's own packages are MariaDB's, so this uses MySQL's repository (x86-64 only).
    [[ "${VERSION_CODENAME:-}" == bookworm && "$(dpkg --print-architecture)" == amd64 ]] || unsupported
    apt_install ca-certificates curl gnupg
    curl -fsSL https://repo.mysql.com/RPM-GPG-KEY-mysql-2025 |
      gpg --batch --yes --dearmor -o /usr/share/keyrings/mysql.gpg
    echo "deb [signed-by=/usr/share/keyrings/mysql.gpg] https://repo.mysql.com/apt/debian bookworm mysql-8.4-lts" \
      >/etc/apt/sources.list.d/mysql.list
    apt_install mysql-community-client
    ;;
  # Alpine ships MariaDB's tools under the MySQL names, which bunker cannot use for MySQL.
  mysql:*) unsupported ;;

  mariadb:ubuntu|mariadb:debian) apt_install mariadb-client ;;
  mariadb:rhel|mariadb:rocky|mariadb:almalinux|mariadb:centos|mariadb:ol|mariadb:fedora) need_root; dnf install -y mariadb ;;
  mariadb:alpine) need_root; apk add --no-cache mariadb-client ;;

  mongodb:ubuntu|mongodb:debian)
    case "${VERSION_CODENAME:-}" in
      jammy|noble) component=multiverse ;;
      bookworm)
        [[ "$(dpkg --print-architecture)" == amd64 ]] || unsupported
        component=main
        ;;
      *) unsupported ;;
    esac
    apt_install ca-certificates curl gnupg
    curl -fsSL https://pgp.mongodb.com/server-8.0.asc |
      gpg --batch --yes --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg
    echo "deb [signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg] https://repo.mongodb.org/apt/${ID} ${VERSION_CODENAME}/mongodb-org/8.0 ${component}" \
      >/etc/apt/sources.list.d/mongodb-org-8.0.list
    apt_install mongodb-database-tools mongodb-mongosh
    ;;
  mongodb:rhel|mongodb:rocky|mongodb:almalinux|mongodb:centos|mongodb:ol)
    need_root
    EL="${VERSION_ID%%.*}"
    [[ "$EL" == 8 || "$EL" == 9 ]] || unsupported
    cat >/etc/yum.repos.d/mongodb-org-8.0.repo <<REPO
[mongodb-org-8.0]
name=MongoDB 8.0
baseurl=https://repo.mongodb.org/yum/redhat/${EL}/mongodb-org/8.0/$(uname -m)/
gpgcheck=1
enabled=1
gpgkey=https://pgp.mongodb.com/server-8.0.asc
REPO
    dnf install -y mongodb-database-tools mongodb-mongosh
    ;;
  *) unsupported ;;
esac

for tool in "${TOOLS[@]}"; do
  command -v "$tool" >/dev/null || die "the packages installed, but $tool is not on PATH"
done
echo "Installed the $DB client tools: ${TOOLS[*]}"
