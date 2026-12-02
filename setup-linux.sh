#!/usr/bin/env bash
# ============================================================
# setup-linux.sh - preparation de l'environnement BanqueZT
# Debian GNU/Linux + Microsoft SQL Server 2022 (installation native)
#
# - cree /var/opt/mssql/BanqueZT/{Backup,Audit}
# - applique mssql:mssql et chmod 750
# - verifie que mssql-server.service est actif
# - verifie l'edition de SQL Server (TDE indisponible en Express)
#
# Usage :
#   sudo ./setup-linux.sh
#   sudo SQLCMDPASSWORD='<mot_de_passe_sa>' ./setup-linux.sh
# ============================================================
set -euo pipefail

BASE_DIR="/var/opt/mssql/BanqueZT"
BACKUP_DIR="${BASE_DIR}/Backup"
AUDIT_DIR="${BASE_DIR}/Audit"
SQL_DATA_ROOT="/var/opt/mssql"
SERVICE="mssql-server"
SQLCMD=""

info() { printf '[INFO] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
die()  { printf '[ERREUR] %s\n' "$*" >&2; exit 1; }

# --- 0) Privileges root (necessaires pour chown/chmod/systemctl) ---
if [[ "${EUID}" -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then
    exec sudo -- "$0" "$@"
  fi
  die "Ce script doit etre execute en root (ou via sudo)."
fi

# --- 1) Verification du service mssql-server ---
if ! systemctl cat "${SERVICE}.service" >/dev/null 2>&1; then
  die "Le service ${SERVICE}.service est introuvable. Verifier l'installation de mssql-server."
fi

if systemctl is-active --quiet "${SERVICE}"; then
  info "${SERVICE}.service est actif."
else
  warn "${SERVICE}.service n'est pas actif. Tentative de demarrage..."
  systemctl start "${SERVICE}" || die "Impossible de demarrer ${SERVICE}.service."
  if systemctl is-active --quiet "${SERVICE}"; then
    info "${SERVICE}.service demarre correctement."
  else
    die "${SERVICE}.service ne demarre pas. Consulter : journalctl -u ${SERVICE} -n 100"
  fi
fi

# --- 2) Verification du compte systeme mssql ---
if ! getent passwd mssql >/dev/null 2>&1; then
  die "Le compte systeme 'mssql' est introuvable (uid/gid attendus : 996/984 sur cette installation)."
fi
MSSQL_UID="$(id -u mssql)"
MSSQL_GID="$(id -g mssql)"
info "Compte systeme mssql : uid=${MSSQL_UID}, gid=${MSSQL_GID}."

# --- 3) Creation des dossiers (parent puis sous-dossiers) ---
if [[ ! -d "${SQL_DATA_ROOT}" ]]; then
  warn "${SQL_DATA_ROOT} est absent : creation avec les droits mssql."
  install -d -o mssql -g mssql -m 700 "${SQL_DATA_ROOT}"
fi

# Le parent /var/opt/mssql/BanqueZT doit exister AVANT Backup et Audit
install -d -o mssql -g mssql -m 750 "${BASE_DIR}"
install -d -o mssql -g mssql -m 750 "${BACKUP_DIR}"
install -d -o mssql -g mssql -m 750 "${AUDIT_DIR}"

chown -R mssql:mssql "${BASE_DIR}"
chmod 750 "${BASE_DIR}" "${BACKUP_DIR}" "${AUDIT_DIR}"

info "Dossiers prepares :"
ls -ld "${BASE_DIR}" "${BACKUP_DIR}" "${AUDIT_DIR}"

# --- 4) Verification de l'edition SQL Server ---
# Cherche sqlcmd (mssql-tools18 en priorite, puis mssql-tools historique).
for candidate in sqlcmd /opt/mssql-tools18/bin/sqlcmd /opt/mssql-tools/bin/sqlcmd; do
  if command -v "${candidate}" >/dev/null 2>&1; then
    SQLCMD="$(command -v "${candidate}")"
    break
  fi
done

EDITION=""
if [[ -n "${SQLCMD}" ]]; then
  info "Client sqlcmd detecte : ${SQLCMD}"
  SA_PASSWORD="${SQLCMDPASSWORD:-${MSSQL_SA_PASSWORD:-}}"
  if [[ -n "${SA_PASSWORD}" ]]; then
    # -C : accepte le certificat auto-signe de l'instance locale (mssql-tools18)
    EDITION="$(SQLCMDPASSWORD="${SA_PASSWORD}" "${SQLCMD}" -S localhost -U sa -C -h -1 -W \
      -Q "SET NOCOUNT ON; SELECT CAST(SERVERPROPERTY('Edition') AS varchar(128));" 2>/dev/null | head -n 1 | tr -d '\r' || true)"
  else
    warn "Mot de passe sa non fourni : verification de l'edition via sqlcmd ignoree."
    warn "Relancer avec : sudo SQLCMDPASSWORD='<mot_de_passe_sa>' ./setup-linux.sh"
  fi
else
  warn "sqlcmd introuvable (mssql-tools18 non installe). Verification de l'edition limitee au journal."
fi

# Repli sans sqlcmd : le journal d'erreurs SQL Server contient la ligne d'edition.
if [[ -z "${EDITION}" && -r "${SQL_DATA_ROOT}/log/errorlog" ]]; then
  EDITION="$(grep -m1 -Eo '(Express|Developer|Standard|Enterprise|Web) Edition' "${SQL_DATA_ROOT}/log/errorlog" 2>/dev/null || true)"
fi

if [[ -n "${EDITION}" ]]; then
  info "Edition SQL Server : ${EDITION}"
  if [[ "${EDITION}" == *Express* ]]; then
    warn "Edition Express detectee : TDE n'est PAS disponible."
    warn "La partie A de chiffrement.sql (CREATE DATABASE ENCRYPTION KEY / SET ENCRYPTION ON) echouera."
    warn "Executer le reste de chiffrement.sql (colonnes, hachage, masquage) ou utiliser une edition superieure."
  fi
else
  warn "Edition non determinee automatiquement."
  warn "Verifier manuellement : sqlcmd -S localhost -U sa -C -Q \"SELECT SERVERPROPERTY('Edition');\""
fi

info "Preparation terminee. Les scripts SQL peuvent etre executes dans l'ordre du README.md."
