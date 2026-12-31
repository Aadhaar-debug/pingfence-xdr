#!/bin/bash
# One-time change of the server's internal host name from wazuh.manager to pingfence.manager, for data created
# under the old name. Stored alerts, inventory and the server's local copies all carry the host name, and the
# dashboard only shows records whose name matches the running server.
# Safe to run again if it was interrupted. Leaves the server and indexer running; the dashboard is stopped.
# Usage: rename-host.sh <docker> <stack-folder> [compose-project]
set -euo pipefail
DOCKER="$1"; cd "$2"; PROJECT="${3:-pingfence-xdr}"
OLD=wazuh.manager; NEW=pingfence.manager; IMAGE=pingfence-xdr/manager:4.14.10-r1

/usr/bin/shlock -f .migrating -p $$ || { echo "The data is already being moved. Wait for it to finish."; exit 1; }
trap 'rm -f .migrating' EXIT
if [ -f .host-renamed ]; then echo "The host was already renamed."; exit 0; fi

rename_in_config() {
  sed -i '' "s#https://$OLD\"#https://$NEW\"#" config/dashboard/app.yml
  sed -i '' "s#<node>$OLD</node>#<node>$NEW</node>#" config/manager/ossec.conf
}
# A new installation has no data yet. A Docker problem must not look like that.
HAVE="$("$DOCKER" volume ls -q)" || { echo "Docker did not answer. Nothing has been changed."; exit 1; }
if ! grep -qx "${PROJECT}_manager-queue" <<< "$HAVE"; then rename_in_config; date > .host-renamed; exit 0; fi

compose() { "$DOCKER" compose -p "$PROJECT" "$@" </dev/null; }
# Talk to the indexer from inside its container, as administrator through its certificate (works with any password).
es() {
  local certs=/usr/share/wazuh-indexer/config/certs
  compose exec -T indexer curl -sS --fail-with-body --cacert $certs/root-ca.pem --cert $certs/admin.pem --key $certs/admin-key.pem \
    -H 'content-type: application/json' -X "$1" "https://wazuh.indexer:9200$2" ${3:+-d "$3"}
}
count() { es GET "/$1/_count?filter_path=count&ignore_unavailable=true" "${2:-}" | tr -dc 0-9; }
# update <indexes> <query clauses> <script>: change matching records and require that every one succeeded.
update() {
  local r
  r=$(es POST "/$1/_update_by_query?refresh=true&ignore_unavailable=true&filter_path=updated,version_conflicts,failures" \
    "{\"query\":{\"bool\":{\"should\":[$2]}},\"script\":{\"lang\":\"painless\",\"source\":\"$3\",\"params\":{\"o\":\"$OLD\",\"n\":\"$NEW\"}}}")
  case "$r" in *'"version_conflicts":0'*'"failures":[]'*) ;; *) echo "Updating $1 failed: $r"; exit 1;; esac
}
term() { echo "{\"term\":{\"$1\":\"$OLD\"}}"; }

echo "Stopping the server and dashboard"
compose stop -t 60 manager dashboard
compose up -d --no-deps indexer
for i in $(seq 1 60); do es GET '/_cluster/health?wait_for_status=yellow&timeout=1s' >/dev/null 2>&1 && break; [ "$i" -lt 60 ] || { echo "The indexer did not start"; exit 1; }; sleep 2; done

# An indexer without records where the server has local copies of them means the data did not load: change nothing.
known=$("$DOCKER" run --rm --network none --user 0 --entrypoint bash -v "${PROJECT}_manager-queue:/queue:ro" "$IMAGE" -c 'ls -d /queue/indexer/db/wazuh-states-* 2>/dev/null | wc -l' | tr -dc 0-9)
stored=$(es GET '/_cat/indices/wazuh-states-*?h=index' | grep -c . || true)
if [ "$known" -gt 0 ] && [ "$stored" = 0 ]; then echo "The indexer has no inventory although the server does. Nothing was changed."; exit 1; fi

echo "Updating the configuration"
rename_in_config

# The last alert written under the old name. If it is not stored yet, Filebeat delivers it after the next start.
last=$("$DOCKER" run --rm --network none --user 0 --entrypoint bash -v "${PROJECT}_manager-logs:/logs:ro" "$IMAGE" -c \
  'grep -h "\"manager\":{\"name\":\"'"$OLD"'\"}" /logs/alerts/alerts.json 2>/dev/null | tail -n 1 | grep -oE "\"id\":\"[0-9]+\.[0-9]+\"" | head -n 1 | cut -d\" -f4' || true)

echo "Updating stored alerts"
alerts='wazuh-alerts-*,wazuh-archives-*'
before=$(count "$alerts")
# Agent 000 is the server itself. The original log text inside an alert is not touched.
update_alerts() {
  update "$alerts" "$(term manager.name),$(term agent.name)" \
    "if (ctx._source.manager?.name == params.o) ctx._source.manager.name = params.n; if (ctx._source.agent?.id == '000' && ctx._source.agent.name == params.o) ctx._source.agent.name = params.n"
}
update_alerts
[ "$(count "$alerts")" = "$before" ] || { echo "The number of alerts changed"; exit 1; }
[ "$(count "$alerts" "{\"query\":$(term manager.name)}")" = 0 ] || { echo "Some alerts still have the old name"; exit 1; }
echo "$before alerts checked"
update 'wazuh-monitoring-*' "$(term host),$(term manager)" \
  "if (ctx._source.host == params.o) ctx._source.host = params.n; if (ctx._source.manager == params.o) ctx._source.manager = params.n"

echo "Renaming the inventory indexes"
for from in $(es GET "/_cat/indices/wazuh-states-*-$OLD?h=index"); do
  to="${from%"$OLD"}$NEW"
  es DELETE "/$to?ignore_unavailable=true" >/dev/null               # left over from an interrupted run
  replicas=$(es GET "/_cat/indices/$from?h=rep" | tr -dc 0-9)      # not carried over by a clone
  es PUT "/$from/_settings" '{"index.blocks.write":true}' >/dev/null
  es PUT "/$from/_clone/$to?wait_for_active_shards=1" "{\"settings\":{\"index.number_of_replicas\":$replicas}}" >/dev/null
  es PUT "/$to/_settings" '{"index.blocks.write":null}' >/dev/null
  es GET "/_cluster/health/$to?wait_for_status=yellow&timeout=60s" >/dev/null
  update "$to" "$(term wazuh.cluster.name)" "ctx._source.wazuh.cluster.name = params.n"
  n=$(count "$from")
  [ "$(count "$to")" = "$n" ] && [ "$(count "$to" "{\"query\":{\"term\":{\"wazuh.cluster.name\":\"$NEW\"}}}")" = "$n" ] || { echo "The copy of $from is incomplete"; exit 1; }
  es DELETE "/$from" >/dev/null
  echo "$to: $n"
done
# The server creates templates under its own name, and the indexer refuses two for the same indexes.
for t in $(es GET "/_cat/templates/wazuh-states-*?h=name"); do
  case "$t" in *"-${OLD}_template") es DELETE "/_index_template/$t" >/dev/null;; esac
done

echo "Renaming the server's local copies"
"$DOCKER" run --rm --network none --user 0 --entrypoint bash -v "${PROJECT}_manager-queue":/queue "$IMAGE" -ec '
  for d in /queue/indexer/*-'"$OLD"' /queue/indexer/db/*-'"$OLD"'; do
    [ -d "$d" ] || continue
    to="${d%'"$OLD"'}'"$NEW"'"; rm -rf "$to"; mv "$d" "$to"
  done'

echo "Starting the server under its new name"
compose up -d --no-deps manager
if [ -n "$last" ]; then
  for i in $(seq 1 60); do
    [ "$(count "$alerts" "{\"query\":{\"term\":{\"id\":\"$last\"}}}")" = 0 ] || break
    [ "$i" -lt 60 ] || { echo "The server did not deliver its last alerts. Run this again."; exit 1; }
    sleep 2
  done
  update_alerts
fi
date > .host-renamed
echo "Host renamed to $NEW"
