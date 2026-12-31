#!/bin/bash
# Gives every built-in account of the services a new random password and saves them in .env, next to
# docker-compose.yml. Run it again at any time for new ones. The server and dashboard restart.
# If a step fails or a new password does not work, the previous passwords are put back.
# Usage: change-passwords.sh [docker] [stack-folder] [compose-project] [--new-install]
# --new-install only writes the files, before the services start for the first time. It does nothing once there is
# a .env or stored data, because the accounts then already exist.
set -euo pipefail
umask 077
DOCKER="${1:-docker}"; STACK="${2:-$(cd "$(dirname "$0")" && pwd)}"; PROJECT="${3:-pingfence-xdr}"; NEW_INSTALL="${4:-}"
cd "$STACK"
USERS=config/indexer/internal_users.yml; APP=config/dashboard/app.yml; BEFORE=.passwords-before
# Indexer account and the name of its password in .env. The first two are used by the services themselves.
ACCOUNTS="admin:INDEXER_PASSWORD kibanaserver:DASHBOARD_PASSWORD kibanaro:KIBANARO_PASSWORD
logstash:LOGSTASH_PASSWORD readall:READALL_PASSWORD snapshotrestore:SNAPSHOTRESTORE_PASSWORD"

/usr/bin/shlock -f .changing-passwords -p $$ || { echo "The passwords are already being changed."; exit 1; }
trap 'rm -f .changing-passwords' EXIT

compose() { "$DOCKER" compose -p "$PROJECT" "$@"; }
web() { compose exec -T indexer curl -sS -m 20 "$@"; }
# As administrator through the certificate, so it works whatever the password is.
as_admin() {
  local certs=/usr/share/wazuh-indexer/config/certs path="$1"; shift
  web --fail-with-body --cacert $certs/root-ca.pem --cert $certs/admin.pem --key $certs/admin-key.pem "https://wazuh.indexer:9200/$path" "$@"
}
saved() { sed -n "s/^$1=//p" "${2:-.env}"; }

# Make the running indexer use the password hashes in internal_users.yml, for the accounts it still has.
apply_hashes() {
  local have a patch=""
  have="$(as_admin _plugins/_security/api/internalusers </dev/null)"
  for a in $ACCOUNTS; do
    a="${a%%:*}"
    case "$have" in *"\"$a\":{"*) ;; *) continue ;; esac
    patch="$patch,{\"op\":\"replace\",\"path\":\"/$a/hash\",\"value\":\"$(awk -v u="$a:" '/^[A-Za-z_]/{c=$1} c==u && $1=="hash:"{gsub(/"/,"",$2); print $2}' $USERS)\"}"
  done
  printf '[%s]' "${patch#,}" | as_admin _plugins/_security/api/internalusers -X PATCH -H 'Content-Type: application/json' -d @- >/dev/null
}

put_back() {
  echo "Putting the previous passwords back"
  cat $BEFORE/internal_users.yml > $USERS; cat $BEFORE/app.yml > $APP
  if [ -f $BEFORE/.env ]; then cp -p $BEFORE/.env .env; else rm -f .env; fi
  apply_hashes && compose up -d --no-deps manager dashboard engine </dev/null && rm -rf $BEFORE
}

if [ -n "$NEW_INSTALL" ]; then
  if [ -f .env ]; then exit 0; fi
  volumes="$("$DOCKER" volume ls -q)"
  if grep -qx "${PROJECT}_indexer-data" <<< "$volumes"; then exit 0; fi
  # Start from complete files if an earlier first start was cut off while writing them.
  if [ -f $BEFORE/ready ]; then cat $BEFORE/internal_users.yml > $USERS; cat $BEFORE/app.yml > $APP; fi
  rm -rf $BEFORE; mkdir $BEFORE; cp -p $USERS $APP $BEFORE/; touch $BEFORE/ready
  trap 'rm -rf $BEFORE .changing-passwords' EXIT
fi

prepare_change() {
  echo "Checking that the indexer is running"
  as_admin _cluster/health </dev/null >/dev/null || { echo "Start the services first. Nothing has been changed."; exit 1; }
  if [ -f $BEFORE/ready ]; then echo "An earlier change was interrupted."; put_back; fi

  rm -rf $BEFORE; mkdir $BEFORE; cp -p $USERS $APP $BEFORE/
  if [ -f .env ]; then cp -p .env $BEFORE/; fi
  touch $BEFORE/ready
  trap 'code=$?; trap - EXIT; if [ $code != 0 ]; then put_back || echo "That failed too. Start the services and run this again."; fi; rm -f .changing-passwords; exit $code' EXIT
}
trap 'exit 130' INT TERM HUP
[ -n "$NEW_INSTALL" ] || prepare_change

echo "Creating new passwords"
new_password() {
  local p
  while :; do
    p="$(openssl rand -base64 60 | tr -dc 'A-Za-z0-9' | cut -c1-28)"
    # The server API insists on small and capital letters, a digit and a symbol.
    case "$p" in *[a-z]*) case "$p" in *[A-Z]*) case "$p" in *[0-9]*) [ ${#p} = 28 ] && break ;; esac ;; esac ;; esac
  done
  echo "${p:0:7}-${p:7:7}-${p:14:7}-${p:21:7}"
}
{
  echo "# Passwords of the Pingfence XDR services, made by change-passwords.sh. Keep this file private."
  if [ -f $BEFORE/.env ]; then grep -vE "^($(for a in $ACCOUNTS api:API_PASSWORD; do printf '%s|' "${a#*:}"; done)-)=|^# Passwords of the" $BEFORE/.env || true; fi
  for a in $ACCOUNTS api:API_PASSWORD; do echo "${a#*:}=$(new_password)"; done
} > $BEFORE/new.env
for a in $ACCOUNTS; do
  echo "${a%%:*}: $(saved "${a#*:}" $BEFORE/new.env | /usr/sbin/htpasswd -niBC 12 x | sed -n 's/^x://p')"
done > $BEFORE/hashes
awk 'NR==FNR{h[$1]=$2; next} /^[A-Za-z_]/{c=$1} $1=="hash:" && (c in h){print "  hash: \"" h[c] "\""; next} {print}' $BEFORE/hashes $BEFORE/internal_users.yml > $BEFORE/new.yml
[ "$(grep -c 'hash: "\$2y\$12\$' $BEFORE/new.yml)" -ge "$(echo $ACCOUNTS | wc -w)" ] || { echo "Could not write $USERS"; exit 1; }
cat $BEFORE/new.yml > $USERS
sed -E "s/^( +password: ).*/\1\"$(saved API_PASSWORD $BEFORE/new.env)\"/" $BEFORE/app.yml > $APP
# Last and in one step: a new install that is interrupted before this has no .env and simply starts over.
if [ -n "$NEW_INSTALL" ]; then rm $BEFORE/ready; fi
mv $BEFORE/new.env .env
if [ -n "$NEW_INSTALL" ]; then echo "Created passwords for this installation"; exit 0; fi

echo "Changing the passwords and restarting the server and dashboard"
apply_hashes
compose up -d --no-deps manager dashboard engine </dev/null

# HTTP status of a sign-in. The password goes through standard input, so it never shows in a process list.
sign_in() { printf 'user = "%s:%s"\n' "$1" "$(saved "$2")" | web -k -K - -o /dev/null -w '%{http_code}' "${@:3}" 2>/dev/null || true; }
check() {
  failed=""
  for a in $ACCOUNTS; do
    [ "$(sign_in "${a%%:*}" "${a#*:}" https://wazuh.indexer:9200/_plugins/_security/authinfo)" = 200 ] || failed="$failed indexer:${a%%:*}"
  done
  [ "$(sign_in wazuh-wui API_PASSWORD -X POST https://manager:55000/security/user/authenticate)" = 200 ] || failed="$failed server-api"
  [ "$(printf '{"username":"admin","password":"%s"}' "$(saved INDEXER_PASSWORD)" | web -k -o /dev/null -w '%{http_code}' -H 'osd-xsrf: true' \
    -H 'Content-Type: application/json' -d @- https://dashboard:5601/auth/login 2>/dev/null || true)" = 200 ] || failed="$failed dashboard"
  compose exec -T manager filebeat test output </dev/null >/dev/null 2>&1 || failed="$failed alert-delivery"
  [ -z "$failed" ]
}
echo "Waiting for the services and trying every new password"
for _ in $(seq 1 40); do if check; then break; fi; sleep 5; done
[ -z "$failed" ] || { echo "Not working with the new passwords:$failed"; exit 1; }
rm -rf $BEFORE
echo "All passwords changed. They are saved in $STACK/.env"
