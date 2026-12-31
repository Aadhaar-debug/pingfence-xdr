#!/bin/bash
# One-time move from the app's earlier "Wazuh" installation to Pingfence XDR.
# Copies every data volume and the configuration to the new names. The old volumes and folder are only read,
# and stay in place as a backup.
# Usage: migrate.sh <docker> <old-stack-folder> <new-stack-folder> [compose-project]
set -euo pipefail
DOCKER="$1"; OLD="$2"; NEW="$3"
OLD_PROJECT=wazuh-mac; PROJECT="${4:-pingfence-xdr}"; IMAGE=pingfence-xdr/manager:4.14.10-r1
VOLUMES="
wazuh_api_configuration:manager-api-config
wazuh_etc:manager-etc
wazuh_logs:manager-logs
wazuh_queue:manager-queue
wazuh_var_multigroups:manager-multigroups
wazuh_integrations:manager-integrations
wazuh_active_response:manager-active-response
wazuh_agentless:manager-agentless
wazuh_wodles:manager-wodles
filebeat_etc:filebeat-etc
filebeat_var:filebeat-var
wazuh-indexer-data:indexer-data
wazuh-dashboard-config:dashboard-config
wazuh-dashboard-custom:dashboard-custom
"

# Only one move at a time: two would clear each other's half-finished copies.
LOCK="$NEW/.migrating"
/usr/bin/shlock -f "$LOCK" -p $$ || { echo "The data is already being moved. Wait for it to finish."; exit 1; }
trap 'rm -f "$LOCK"' EXIT
if [ -f "$NEW/.migrated" ]; then echo "The data was already moved."; exit 0; fi

# A Docker problem must not look like "there is no such volume".
HAVE="$("$DOCKER" volume ls -q)" || { echo "Docker did not answer. Nothing has been changed."; exit 1; }
has() { grep -qx "$1" <<< "$HAVE"; }
# Data that is already there under the new names is newer than the old backup (for example after the stack folder was deleted).
if [ ! -f "$NEW/.migration-started" ] && { has "${PROJECT}_indexer-data" || has "${PROJECT}_manager-etc"; }; then
  echo "There is data under the new name already. It is kept, and the old data stays as a backup."; date > "$NEW/.migrated"; exit 0
fi

# Changed passwords live in the old docker-compose.yml, which is replaced by the new version.
passwords() { "$DOCKER" compose -f "$1" config | grep -oE '[A-Z]+_PASSWORD: .*' | sort -u; }
if [ -f "$OLD/docker-compose.yml" ] && [ "$(passwords "$OLD/docker-compose.yml")" != "$(passwords "$NEW/docker-compose.yml")" ]; then
  echo "The old docker-compose.yml has custom passwords. Put them in"
  echo "$NEW/.env as INDEXER_PASSWORD=, DASHBOARD_PASSWORD= and API_PASSWORD=, then start again. Nothing has been changed."
  exit 1
fi

echo "Copying configuration and certificates"
copy() { if [ -f "$OLD/config/$1" ]; then mkdir -p "$(dirname "$NEW/config/$2")"; cp -p "$OLD/config/$1" "$NEW/config/$2"; fi; }
if [ -d "$OLD/config/wazuh_indexer_ssl_certs" ]; then
  mkdir -p "$NEW/config/certs"; chmod 700 "$NEW/config/certs"
  cp -p "$OLD"/config/wazuh_indexer_ssl_certs/* "$NEW/config/certs/"
fi
copy wazuh_cluster/wazuh_manager.conf manager/ossec.conf
copy wazuh_indexer/wazuh.indexer.yml indexer/opensearch.yml
copy wazuh_indexer/internal_users.yml indexer/internal_users.yml
copy wazuh_dashboard/opensearch_dashboards.yml dashboard/opensearch_dashboards.yml
copy wazuh_dashboard/wazuh.yml dashboard/app.yml
grep -q '^opensearchDashboards.branding' "$NEW/config/dashboard/opensearch_dashboards.yml" ||
  printf '\n# Pingfence XDR branding\nopensearchDashboards.branding.applicationTitle: "Pingfence XDR"\n' >> "$NEW/config/dashboard/opensearch_dashboards.yml"
grep -q '^customization.reports' "$NEW/config/dashboard/app.yml" ||
  printf '\ncustomization.reports.header: "Pingfence XDR"\ncustomization.reports.footer: "Pingfence XDR"\n' >> "$NEW/config/dashboard/app.yml"

date > "$NEW/.migration-started"
echo "Stopping the old services"
"$DOCKER" compose -p "$OLD_PROJECT" down

for pair in $VOLUMES; do
  from="${OLD_PROJECT}_${pair%%:*}"; name="${pair##*:}"; to="${PROJECT}_$name"
  has "$from" || continue
  echo "Copying data: $name"
  "$DOCKER" volume create --label com.docker.compose.project="$PROJECT" --label com.docker.compose.volume="$name" "$to" >/dev/null
  # The listing of every file with its size, owner and mode must be the same on both sides.
  "$DOCKER" run --rm --network none --user 0 --entrypoint bash -v "$from":/from:ro -v "$to":/to "$IMAGE" -ec '
    find /to -mindepth 1 -delete
    cp -a /from/. /to/
    list() { (cd "$1" && find . -printf "%y %U:%G %m %P " \( -type f -printf "%s\n" -o -printf "\n" \) | LC_ALL=C sort | sha256sum); }
    [ "$(list /from)" = "$(list /to)" ] || { echo "copy of this volume does not match the original"; exit 1; }'
done

# Filebeat remembers how far it has read today's alerts by the file's inode, which is different in the copy.
# Without this it would read the file from the start and store all of today's alerts a second time.
echo "Carrying over the alert reading position"
"$DOCKER" run --rm --network none --user 0 --entrypoint bash -v "${OLD_PROJECT}_wazuh_logs":/old:ro -v "${PROJECT}_manager-logs":/new:ro \
  -v "${PROJECT}_filebeat-var":/filebeat "$IMAGE" -ec '
  f=alerts/alerts.json; registry=/filebeat/registry/filebeat
  [ -f /old/$f ] && [ -d $registry ] || exit 0
  a=$(stat -c %i /old/$f); b=$(stat -c %i /new/$f)
  sed -i "s/native::$a-/native::$b-/g; s/\"inode\":$a\([,}]\)/\"inode\":$b\1/g" $registry/*.json'

date > "$NEW/.migrated"; rm -f "$NEW/.migration-started"
echo "Data moved. The original volumes (${OLD_PROJECT}_*) were kept as a backup."
