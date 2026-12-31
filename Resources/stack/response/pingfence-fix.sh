#!/bin/sh
# Pingfence XDR remote fixes. Installed on an agent as active-response/bin/pingfence-fix (owner root, mode 750).
# The server starts it with one line of JSON holding extra_args: [request id, action, target in base64url].
# Only the actions below exist. Targets are checked, and are never run as commands.
# Each result is one JSON line in active-responses.log, which the agent sends to the server.
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH LC_ALL=C
umask 077
HOME_DIR=$(cd "$(dirname "$0")/../.." && pwd) || exit 1
LOG="$HOME_DIR/logs/active-responses.log"; STORE="$HOME_DIR/pingfence"; OS=$(uname -s)

clean() { printf '%s' "$1" | tr '\n\t\r' '   ' | tr -d '\000-\037"\\' | cut -c1-6000; }
report() { # status, message, before, after
  printf '{"pingfence":{"kind":"fix","id":"%s","action":"%s","target":"%s","status":"%s","message":"%s","before":"%s","after":"%s"}}\n' \
    "$ID" "$ACTION" "$(clean "$TARGET")" "$1" "$(clean "$2")" "$(clean "$3")" "$(clean "$4")" >> "$LOG"
}
finish() { report "$@"; exit 0; }

if [ "$1" != --worker ]; then
  IFS= read -r line
  # Undo messages ("command":"delete") are not used.
  printf '%s' "$line" | grep -q '"command":"add"' || exit 0
  set -- $(printf '%s' "$line" | sed -n 's/.*"extra_args":\["\([A-Za-z0-9-]\{8,64\}\)","\([a-z-]\{3,30\}\)","\([A-Za-z0-9_=-]*\)"\].*/\1 \2 \3/p')
  [ $# -ge 2 ] || exit 1
  # The agent waits for this script, so the work goes on in the background.
  if command -v setsid >/dev/null 2>&1; then setsid "$0" --worker "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
  else nohup "$0" --worker "$1" "$2" "$3" </dev/null >/dev/null 2>&1 & fi
  exit 0
fi

ID=$2; ACTION=$3
TARGET=$(printf '%s' "$4" | tr '_-' '/+' | base64 -d 2>/dev/null)
mkdir -p "$STORE/backup" "$STORE/quarantine" "$STORE/seen" && chmod 700 "$STORE"
# The app repeats a request that seems lost. Each one runs only once.
mkdir "$STORE/seen/$ID" 2>/dev/null || exit 0
find "$STORE/seen" -mindepth 1 -maxdepth 1 -mtime +30 -exec rmdir {} + 2>/dev/null
# One fix at a time. mkdir is atomic; a lock whose process is gone is taken over.
n=0
until mkdir "$STORE/lock" 2>/dev/null; do
  p=$(cat "$STORE/lock/pid" 2>/dev/null)
  if [ -z "$p" ] && [ -n "$(find "$STORE/lock" -maxdepth 0 -mmin +1 2>/dev/null)" ]; then rm -rf "$STORE/lock"; continue; fi
  if [ -n "$p" ] && command -v ps >/dev/null 2>&1 && ! ps -p "$p" -o args= 2>/dev/null | grep -q -e '--worker'; then rm -rf "$STORE/lock"; continue; fi
  if [ -n "$p" ] && ! kill -0 "$p" 2>/dev/null; then rm -rf "$STORE/lock"; continue; fi
  [ $n -gt 0 ] || report running "Waiting for another fix to end"      # otherwise the app takes it for lost
  n=$((n+1)); [ $n -lt 900 ] || finish failed "Another fix was still running after 30 minutes"
  sleep 2
done
echo $$ > "$STORE/lock/pid"; OUT="$STORE/out.$$"
trap 'rm -rf "$STORE/lock" "$OUT"' EXIT
trap 'report failed "The fix was interrupted"; exit 1' INT TERM HUP
report running "Started"

keep() { # copy a file before changing it, so it can be put back by hand
  [ -f "$1" ] && cp -p "$1" "$STORE/backup/$(printf '%s' "$1" | tr / _).$ID"; return 0
}
last_error() { tail -3 "$OUT" 2>/dev/null; }
rescan() { ( sleep 25; "$HOME_DIR/bin/wazuh-control" restart ) >/dev/null 2>&1 & }

# ---- software updates
version_of() {
  if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Version}' "$1" 2>/dev/null
  else rpm -q --qf '%{VERSION}-%{RELEASE}' "$1" 2>/dev/null; fi
}
update_packages() {
  [ "$OS" = Linux ] || finish failed "Package updates are for Linux agents"
  names=""; before=""; count=0
  for p in $(printf '%s' "$TARGET" | tr ',' ' '); do
    case "$p" in -*|*[!A-Za-z0-9.+_:-]*|wazuh-*) finish failed "Package name not allowed: $p" ;; esac
    v=$(version_of "$p") && [ -n "$v" ] || continue
    names="$names $p"; before="$before $p=$v"; count=$((count+1))
  done
  [ $count -gt 0 ] || finish failed "None of these packages is installed"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
    apt-get -o DPkg::Lock::Timeout=300 -o APT::Update::Error-Mode=any update >"$OUT" 2>&1 || finish failed "Could not read the update list: $(last_error)"
    apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -y --no-remove --only-upgrade install $names >"$OUT" 2>&1; rc=$?
  elif command -v dnf >/dev/null 2>&1; then dnf -y upgrade $names >"$OUT" 2>&1; rc=$?
  elif command -v yum >/dev/null 2>&1; then yum -y update $names >"$OUT" 2>&1; rc=$?
  else finish failed "No supported package manager"; fi
  [ $rc = 0 ] || finish failed "The update failed: $(last_error)" "$before"
  changed=0; old=""; new=""
  for pair in $before; do
    v=$(version_of "${pair%%=*}")
    if [ "$v" != "${pair#*=}" ]; then changed=$((changed+1)); old="$old $pair"; new="$new ${pair%%=*}=$v"; fi
  done
  [ $changed -gt 0 ] || finish no_update "The vendor has not released a newer version yet" "$before"
  finish fixed "Updated $changed of $count packages" "$old" "$new"
}

# ---- settings. Each one is changed, then read back.
perm() { # mode, path...
  m=$1; shift; found=0; bad=0
  for f in "$@"; do [ -e "$f" ] && [ ! -L "$f" ] || continue; found=1
    chown root "$f" && chgrp 0 "$f" && chmod "$m" "$f" || bad=1; done
  [ $found = 1 ] || finish not_applicable "This file does not exist here"
  [ $bad = 0 ]
}
kernel() { # name=value...
  f=/etc/sysctl.d/60-pingfence.conf; touch "$f"; keep "$f"; ok=0
  for kv in "$@"; do k=${kv%%=*}
    sysctl -n "$k" >/dev/null 2>&1 || continue      # for example no IPv6 here
    # A line in sysctl.conf is read later and would win at the next start.
    if grep -q "^[[:space:]]*$k[[:space:]]*=" /etc/sysctl.conf 2>/dev/null; then keep /etc/sysctl.conf; sed -i "s/^[[:space:]]*$k[[:space:]]*=/# &/" /etc/sysctl.conf; fi
    { grep -v "^$k *=" "$f"; echo "$k = ${kv#*=}"; } > "$f.new"; cat "$f.new" > "$f"; rm -f "$f.new"; chmod 644 "$f"
    sysctl -w "$kv" >"$OUT" 2>&1; [ "$(sysctl -n "$k" 2>/dev/null)" = "${kv#*=}" ] || ok=1
  done; return $ok
}
login_def() { # name, value
  f=/etc/login.defs; [ -f $f ] || return 1; keep $f
  { grep -vE "^[[:space:]]*$1[[:space:]]" $f; printf '%s\t%s\n' "$1" "$2"; } > "$OUT" && cat "$OUT" > $f && grep -q "^$1	$2$" $f
}
pref() { # file, key, type, value
  defaults write "$1" "$2" "$3" "$4" && chmod 644 "$1.plist"; r=$(defaults read "$1" "$2"); case "$4" in true) [ "$r" = 1 ] ;; *) [ "$r" = "$4" ] ;; esac
}
NOTICE="Authorized use only. Activity on this computer may be monitored and recorded."
SU=/Library/Preferences/com.apple.SoftwareUpdate; FW=/usr/libexec/ApplicationFirewall/socketfilterfw
fix_setting() {
  case "$OS:$TARGET" in
    Darwin:update-download) pref $SU AutomaticDownload -bool true ;;
    Darwin:update-install) pref $SU AutomaticallyInstallMacOSUpdates -bool true ;;
    Darwin:update-security) pref $SU ConfigDataInstall -bool true && pref $SU CriticalUpdateInstall -bool true ;;
    Darwin:firewall) $FW --setglobalstate on >"$OUT" 2>&1; $FW --getglobalstate | grep -q enabled ;;
    Darwin:firewall-stealth) $FW --setstealthmode on >"$OUT" 2>&1; $FW --getstealthmode | grep -qE 'enabled|is on' ;;
    Darwin:login-message) pref /Library/Preferences/com.apple.loginwindow LoginwindowText -string "$NOTICE" ;;
    Darwin:login-name) pref /Library/Preferences/com.apple.loginwindow SHOWFULLNAME -bool true ;;
    Darwin:login-banner) keep /Library/Security/PolicyBanner.txt; echo "$NOTICE" > /Library/Security/PolicyBanner.txt && chmod 644 /Library/Security/PolicyBanner.txt ;;
    Darwin:bonjour) pref /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements -bool true ;;
    Darwin:sudo-timeout|Linux:sudo-timeout)
      [ -d /etc/sudoers.d ] || finish not_applicable "sudo is not installed"
      echo 'Defaults timestamp_timeout=0' > "$STORE/sudo" && visudo -cf "$STORE/sudo" >"$OUT" 2>&1 && install -m 440 -o root -g 0 "$STORE/sudo" /etc/sudoers.d/10_pingfence && visudo -c >"$OUT" 2>&1 || { rm -f /etc/sudoers.d/10_pingfence; return 1; } ;;
    Linux:crontab) perm 600 /etc/crontab ;;
    Linux:cron-hourly|Linux:cron-daily|Linux:cron-weekly|Linux:cron-monthly|Linux:cron-d) perm 700 "/etc/$(echo "$TARGET" | sed 's/-/./')" ;;
    Linux:sshd-config) perm 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf ;;
    Linux:ssh-private-keys) perm 600 $(ls /etc/ssh/ssh_host_*_key 2>/dev/null) ;;
    Linux:ssh-public-keys) perm 644 $(ls /etc/ssh/ssh_host_*_key.pub 2>/dev/null) ;;
    Linux:opasswd) perm 600 /etc/security/opasswd /etc/security/opasswd.old ;;
    Linux:issue|Linux:issue-net) f=/etc/$(echo "$TARGET" | tr - .); keep $f; echo "$NOTICE" > $f && chmod 644 $f ;;
    Linux:core-dumps) mkdir -p /etc/security/limits.d && echo '* hard core 0' > /etc/security/limits.d/60-pingfence.conf && chmod 644 /etc/security/limits.d/60-pingfence.conf && kernel fs.suid_dumpable=0 ;;
    Linux:send-redirects) kernel net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 ;;
    Linux:accept-redirects) kernel net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.default.accept_redirects=0 net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0 ;;
    Linux:secure-redirects) kernel net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.default.secure_redirects=0 ;;
    Linux:source-route) kernel net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0 net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0 ;;
    Linux:log-martians) kernel net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1 ;;
    Linux:pass-max-days) login_def PASS_MAX_DAYS 365 ;;
    Linux:pass-min-days) login_def PASS_MIN_DAYS 1 ;;
    Linux:pass-warn-age) login_def PASS_WARN_AGE 7 ;;
    *) finish failed "This setting has no automatic fix" ;;
  esac
}

# ---- threats
allowed_file() { # personal and temporary places only: a system file in quarantine could stop the computer
  case "$1" in *..*|*//*) return 1 ;; esac
  case "$1" in /Users/*/*|/home/*/*|/root/*|/tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/dev/shm/*|/Applications/*|/Library/LaunchAgents/*|/Library/LaunchDaemons/*|/opt/*|/srv/*|/var/www/*) return 0 ;; esac; return 1
}
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -c1-64; }
quarantine() { # target: expected sha256, colon, path
  want=${TARGET%%:*}; path=${TARGET#*:}
  [ -f "$path" ] && [ ! -L "$path" ] || finish failed "The file is no longer there"
  # Stay inside the folder and use its real place: a folder that is exchanged for a link later has no effect.
  name=./${path##*/}; cd -P "$(dirname "$path")" || finish failed "The file is no longer there"; real=$(pwd -P)/${path##*/}
  allowed_file "$real" || finish failed "Files in system folders are not quarantined automatically"
  have=$(sum "$name"); [ "$want" = "$have" ] || finish failed "The file has changed since the alert. Check it first." "$want" "$have"
  q="$STORE/quarantine/$ID"; printf '%s' "$real" > "$q.path"; ls -ln "$name" | awk 'NR==1{print $3":"$4}' > "$q.owner"
  if [ "$OS" = Darwin ]; then stat -f %Mp%Lp "$name"; else stat -c %a "$name"; fi > "$q.mode"
  [ "$(cat "$q.path")" = "$real" ] && [ -s "$q.owner" ] && [ -s "$q.mode" ] || { rm -f "$q".*; finish failed "There is no room to save where the file came from. It was not moved."; }
  # The folder is closed to everyone but root. The mode stays, because the file can have a second name elsewhere.
  mv "$name" "$q.file" && [ -f "$q.file" ] && [ ! -L "$q.file" ] && [ ! -e "$name" ] || finish failed "Could not move the file"
  finish fixed "Moved to quarantine. It can be restored." "$real" "sha256 $have"
}
put() { if [ "$OS" = Darwin ]; then mv -nh "$1" "$2"; else mv -nT "$1" "$2"; fi; }      # never through a link, never over a file
restore() { # target: id of the quarantine request
  case "$TARGET" in *[!A-Za-z0-9-]*|'') finish failed "Unknown quarantine entry" ;; esac
  q="$STORE/quarantine/$TARGET"; [ -f "$q.file" ] || finish failed "Unknown quarantine entry"
  path=$(cat "$q.path"); d=${path%/*}; name=./${path##*/}
  cd -P "$d" 2>/dev/null && [ "$(pwd -P)" = "$d" ] || finish failed "The original folder is gone or was replaced"
  [ ! -e "$name" ] && [ ! -L "$name" ] || finish failed "A file with this name exists again"
  chown "$(cat "$q.owner")" "$q.file" && chmod "$(cat "$q.mode")" "$q.file" && put "$q.file" "$name" && [ ! -e "$q.file" ] || finish failed "Could not restore the file"
  rm -f "$q".*; finish fixed "File restored" "" "$path"
}
program() { # name of a running process; nothing if it has ended (a zombie has)
  if command -v ps >/dev/null 2>&1; then case "$(ps -p "$1" -o stat= 2>/dev/null)" in Z*|'') ;; *) ps -p "$1" -o comm= 2>/dev/null ;; esac
  elif ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; then cat "/proc/$1/comm" 2>/dev/null; fi
}
stop_process() { # target: pid, colon, program name
  pid=${TARGET%%:*}; name=${TARGET#*:}
  case "$pid" in *[!0-9]*|''|0|1) finish failed "Not a valid process" ;; esac
  now=$(program "$pid"); now=${now##*/}
  [ -n "$now" ] || finish failed "The process has already ended"
  # Linux keeps only 15 characters of a program name.
  short() { if [ "$OS" = Linux ]; then printf %.15s "$1"; else printf %s "$1"; fi; }
  [ "$(short "$now")" = "$(short "$name")" ] || finish failed "Process $pid is now a different program" "$name" "$now"
  case "$now" in launchd|systemd|init|kernel_task|WindowServer|loginwindow|wazuh-*|sshd|dockerd|containerd) finish failed "This process is protected" ;; esac
  kill "$pid"; i=0; while [ -n "$(program "$pid")" ] && [ $i -lt 5 ]; do sleep 1; i=$((i+1)); done
  [ -n "$(program "$pid")" ] && { kill -9 "$pid"; sleep 1; }
  [ -n "$(program "$pid")" ] && finish failed "The process did not stop"
  finish fixed "Process stopped" "$now ($pid)"
}

# ---- network. Rules live in their own table or anchor, and end with a restart of the computer.
servers() { # numeric addresses of the servers this agent reports to
  sed -n 's/.*<address>\([^<]*\)<.*/\1/p' "$HOME_DIR/etc/ossec.conf" | while read -r a; do
    case "$a" in *[!0-9.]*) if [ "$OS" = Darwin ]; then dscacheutil -q host -a name "$a" | awk '/^ip_address/{print $2}'; else getent ahostsv4 "$a" | awk '{print $1}'; fi ;; *) echo "$a" ;; esac
  done | sort -u
}
# While isolated, name lookups are blocked. Keep the server's name in the hosts file so the agent can reconnect.
unpin() { grep -q '# pingfence-isolation$' /etc/hosts && { grep -v '# pingfence-isolation$' /etc/hosts > "$STORE/hosts"; cat "$STORE/hosts" > /etc/hosts; }; return 0; }
pin() {
  unpin
  [ -z "$(tail -c 1 /etc/hosts)" ] || echo >> /etc/hosts
  sed -n 's/.*<address>\([^<]*\)<.*/\1/p' "$HOME_DIR/etc/ossec.conf" | grep '[^0-9.]' | while read -r a; do
    if [ "$OS" = Darwin ]; then dscacheutil -q host -a name "$a" | awk '/^ip_address/{print $2}'; else getent ahostsv4 "$a" | awk '{print $1}'; fi | sort -u | while read -r i; do echo "$i $a # pingfence-isolation"; done
  done >> /etc/hosts
}
boot() { cat /proc/sys/kernel/random/boot_id 2>/dev/null || sysctl -n kern.boottime | sed 's/.*{ sec = \([0-9]*\).*/\1/'; }
valid_ip() { case "$1" in *[!0-9.]*) return 1 ;; esac; printf '%s' "$1" | grep -qE '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$'; }
apply_network() { # build all rules from the saved state and load them in one step
  B="$STORE/blocked"; touch "$B"; iso=0; [ -f "$STORE/isolated" ] && iso=1
  srv=$(servers); [ -n "$srv" ] || [ $iso = 0 ] || return 1
  if [ "$OS" = Darwin ]; then
    { if [ $iso = 1 ]; then echo "pass quick on lo0 all"
        for a in $srv; do echo "pass out quick to $a keep state"; done
        echo "pass out quick proto udp from any port 68 to any port 67"; echo "pass in quick proto udp from any port 67 to any port 68"; echo "block drop quick all"
      else while read -r a; do echo "block drop quick from $a to any"; echo "block drop quick from any to $a"; done < "$B"; fi; } > "$STORE/pf"
    pfctl -a com.apple/pingfence -f "$STORE/pf" >"$OUT" 2>&1 || return 1
    pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || pfctl -E >>"$OUT" 2>&1
    pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || return 1
    if [ $iso = 1 ]; then pfctl -k 0.0.0.0/0 >/dev/null 2>&1; else while read -r a; do pfctl -k "$a" -k 0.0.0.0/0; pfctl -k 0.0.0.0/0 -k "$a"; done < "$B" >/dev/null 2>&1; fi
    return 0
  fi
  command -v nft >/dev/null 2>&1 || finish failed "This action needs nftables on the computer"
  { echo "table inet pingfence"; echo "delete table inet pingfence"; echo "table inet pingfence {"
    for d in input output forward; do
      if [ $d = input ]; then dev=iifname; else dev=oifname; fi
      echo " chain $d { type filter hook $d priority -10; policy accept;"
      if [ $iso = 1 ]; then
        [ $d = forward ] || echo "  $dev \"lo\" accept"
        [ $d = output ] && { for a in $srv; do echo "  ip daddr $a accept"; done; echo "  udp sport 68 udp dport 67 accept"; }
        [ $d = input ] && { for a in $srv; do echo "  ip saddr $a ct state established accept"; done; echo "  udp sport 67 udp dport 68 accept"; }
        echo "  drop"
      else while read -r a; do echo "  ip saddr $a drop"; echo "  ip daddr $a drop"; done < "$B"; fi
      echo " }"
    done; echo "}"; } > "$STORE/nft"
  nft -f "$STORE/nft" >"$OUT" 2>&1
}
network() {
  B="$STORE/blocked"
  # The firewall rules are gone after a restart, so the saved state is too.
  if [ "$(cat "$STORE/boot" 2>/dev/null)" != "$(boot)" ]; then rm -f "$B" "$STORE/isolated"; unpin; boot > "$STORE/boot"; fi
  touch "$B"
  [ "$OS" = Darwin ] || command -v nft >/dev/null 2>&1 || finish failed "This action needs nftables on the computer"
  case "$ACTION" in
    block-address|unblock-address)
      valid_ip "$TARGET" || finish failed "Not a valid IPv4 address"
      case "$TARGET" in 0.*|127.*|255.*) finish failed "This address is protected" ;; esac
      { if [ "$OS" = Darwin ]; then ifconfig | awk '$1=="inet"{print $2}'; else ip -4 -o addr 2>/dev/null | awk '{sub(/\/.*/,"",$4); print $4}'; hostname -I 2>/dev/null | tr ' ' '\n'; fi; } | grep -qxF "$TARGET" && finish failed "This is the computer's own address"
      servers | grep -qxF "$TARGET" && finish failed "This is the address of the Pingfence server"
      cp "$B" "$B.old"; grep -vxF "$TARGET" "$B.old" > "$B"; [ "$ACTION" = unblock-address ] || echo "$TARGET" >> "$B"
      apply_network || { cat "$B.old" > "$B"; finish failed "The firewall refused the rule: $(last_error)"; }
      [ "$ACTION" = block-address ] && finish fixed "Address blocked in both directions" || finish fixed "Address allowed again" ;;
    isolate) pin; touch "$STORE/isolated"; apply_network || { rm -f "$STORE/isolated"; unpin; finish failed "The computer could not be isolated: $(last_error)"; }
      finish fixed "Isolated. Only the Pingfence server can be reached." "" "$(servers | tr '\n' ' ')" ;;
    release) rm -f "$STORE/isolated"; apply_network || finish failed "The rules could not be removed: $(last_error)"; unpin; finish fixed "Back on the network" ;;
  esac
}

# ---- accounts
expired() { [ "$(chage -l "$1" 2>/dev/null | sed -n 's/^Account expires[^:]*: *//p')" = "Jan 02, 1970" ]; }
no_password() { case "$(passwd -S "$1" 2>/dev/null | awk '{print $2}')" in L|LK) return 0 ;; esac; return 1; }
locked() { if [ "$OS" = Darwin ]; then pwpolicy -u "$1" -authentication-allowed 2>&1 | grep -qi disabled; else expired "$1"; fi; }
usable() { # can this administrator still sign in?
  locked "$1" && return 1
  [ "$OS" = Darwin ] || ! no_password "$1" || [ -s "$(getent passwd "$1" | cut -d: -f6)/.ssh/authorized_keys" ]
}
sign_out() { if command -v pkill >/dev/null 2>&1; then pkill -KILL -u "$1"; else for d in /proc/[0-9]*; do [ "$(stat -c %u "$d" 2>/dev/null)" = "$1" ] && kill -9 "${d#/proc/}"; done; fi 2>/dev/null; return 0; }
account() { # target: user name. Locks or unlocks a local account and ends its sessions.
  case "$TARGET" in *[!A-Za-z0-9._-]*) finish failed "Not a valid user name" ;; esac
  u=$TARGET; printf '%s' "$u" | grep -qE '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' || finish failed "Not a valid user name"
  uid=$(id -u "$u" 2>/dev/null) || finish failed "There is no local account with this name"
  first=1000; [ "$OS" != Darwin ] || first=500
  [ "$uid" -ge $first ] && [ "$uid" != 65534 ] || finish failed "System accounts are protected"
  mark="$STORE/disabled.$u"
  if [ "$ACTION" = disable-user ]; then
    if locked "$u"; then sign_out "$uid"; finish fixed "This account was already locked" "$u"; fi
    rm -f "$mark"      # locked by Pingfence earlier and opened by hand since
    if [ "$OS" = Darwin ]; then group=$(dscl . -read /Groups/admin GroupMembership | cut -d: -f2-)
    else group="$(getent group sudo wheel admin | cut -d: -f4 | tr ',\n' '  ') $(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | awk '$1 ~ /^[a-z_][a-z0-9._-]*$/ && /=/ {print $1}' | tr '\n' ' ')"; fi
    case " $group " in *" $u "*) admins=0
      for a in $group; do [ "$a" != "$u" ] && [ "$(id -u "$a" 2>/dev/null || echo 0)" -ge $first ] && usable "$a" && admins=$((admins+1)); done
      [ $admins -gt 0 ] || finish failed "This is the only administrator who can sign in. Locking it would lock everyone out." ;; esac
    if [ "$OS" = Darwin ]; then pwpolicy -u "$u" -disableuser >"$OUT" 2>&1 || finish failed "The account could not be locked: $(last_error)"
      locked "$u" || finish failed "The account could not be locked"; touch "$mark"
    else
      # Line 1: the end date before. Line 2: whether the password was locked by hand already, so it stays that way.
      { chage -l "$u" | sed -n 's/^Account expires[^:]*: *//p'; no_password "$u" && echo locked; } > "$mark"
      usermod -L -e 1 "$u" >"$OUT" 2>&1 && locked "$u" || { rm -f "$mark"; finish failed "The account could not be locked: $(last_error)"; }
    fi
    sign_out "$uid"; finish fixed "Account locked and signed out" "$u"
  fi
  [ -f "$mark" ] || finish failed "This account was not locked by Pingfence"
  if [ "$OS" = Darwin ]; then pwpolicy -u "$u" -enableuser >"$OUT" 2>&1
  else e=$(head -1 "$mark"); case "$e" in never|'') e="" ;; *) e=$(date -d "$e" +%F 2>/dev/null) ;; esac
    usermod -e "$e" "$u" >"$OUT" 2>&1 && { grep -qx locked "$mark" || usermod -U "$u" >/dev/null 2>&1; true; }
  fi || finish failed "The account could not be unlocked: $(last_error)"
  rm -f "$mark"; finish fixed "Account unlocked" "" "$u"
}

# ---- programs that start by themselves
startup() { # target: path of a launchd file or a systemd unit file
  f=$TARGET; b=${f##*/}; undo=0; [ "$ACTION" = enable-startup ] && undo=1
  case "$f" in *..*|*//*) finish failed "Not a valid path" ;; esac
  case "$b" in *[!A-Za-z0-9@._-]*|''|com.wazuh*|wazuh*|com.pingfence*|ai.pingfence*|pingfence*) finish failed "This item is protected" ;; esac
  case "$OS:$f" in
    Darwin:/Library/LaunchDaemons/*.plist|Darwin:/Library/LaunchAgents/*.plist|Darwin:/Users/*/Library/LaunchAgents/*.plist)
      off="$STORE/startup"; mkdir -p "$off"; saved="$off/$(printf '%s' "$f" | tr / _)"
      if [ $undo = 1 ]; then
        [ -f "$saved" ] || finish failed "This item was not turned off by Pingfence"; [ ! -e "$f" ] || finish failed "A file with this name exists again"
        mv "$saved" "$f"; case "$f" in /Library/LaunchDaemons/*) launchctl bootstrap system "$f" >/dev/null 2>&1 ;; esac
        finish fixed "Turned on again. User items start at the next login." "" "$f"
      fi
      [ -f "$f" ] && [ ! -L "$f" ] || finish failed "The file does not exist"
      label=$(plutil -extract Label raw -o - "$f" 2>/dev/null)
      case "$f" in /Library/LaunchDaemons/*) launchctl bootout "system/$label" >/dev/null 2>&1 ;;
        /Users/*) o=$(stat -f %u "$f"); launchctl bootout "gui/$o/$label" >/dev/null 2>&1 ;;
        *) who | awk '$2=="console"{print $1}' | sort -u | while read -r a; do launchctl bootout "gui/$(id -u "$a")/$label" >/dev/null 2>&1; done ;; esac
      mv "$f" "$saved" && [ ! -e "$f" ] || finish failed "The file could not be moved"
      finish fixed "Stopped, and it no longer starts by itself" "$f" ;;
    Linux:/etc/systemd/system/*.service|Linux:/etc/systemd/system/*.timer)
      command -v systemctl >/dev/null 2>&1 || finish failed "This computer does not use systemd"
      [ -f "$f" ] || finish failed "The file does not exist"
      if [ $undo = 1 ]; then systemctl enable --now "$b" >"$OUT" 2>&1; else systemctl disable --now "$b" >"$OUT" 2>&1; fi || finish failed "The service did not change: $(last_error)"
      [ $undo = 1 ] && finish fixed "Turned on again" "" "$f" || finish fixed "Stopped, and it no longer starts by itself" "$f" ;;
    Linux:/etc/cron.d/*)
      off="$STORE/startup"; mkdir -p "$off"; saved="$off/$(printf '%s' "$f" | tr / _)"
      if [ $undo = 1 ]; then [ -f "$saved" ] && [ ! -e "$f" ] || finish failed "This item was not turned off by Pingfence"; mv "$saved" "$f" && finish fixed "Turned on again" "" "$f"
      else [ -f "$f" ] && [ ! -L "$f" ] && mv "$f" "$saved" && [ ! -e "$f" ] && finish fixed "It no longer starts by itself" "$f"; fi; finish failed "The file could not be moved" ;;
    *) finish failed "Only startup items in the standard places can be changed" ;;
  esac
}

# ---- evidence. Read-only; each part is sent as text in pieces.
part() { # name; reads text
  tr '\t\r' '  ' | tr -d '\000-\011\013-\037' | sed 's/\\/\\\\/g; s/"/\\"/g' | head -c 300000 | awk -v id="$ID" -v name="$1" '
    function send() { if (t != "") { n++; printf "{\"pingfence\":{\"kind\":\"evidence\",\"id\":\"%s\",\"part\":\"%s\",\"number\":%d,\"text\":\"%s\"}}\n", id, name, n, t; t = "" } }
    { l = substr($0, 1, 700); sub(/\\+$/, "", l); if (length(t) + length(l) > 6000) send(); t = t l "\\n" } END { send() }' >> "$LOG"
}
# A command line can hold a password; hide the value after the usual names.
hide() {
  sed -E -e 's#(://[^/ :@]*:)[^@ /]+@#\1***@#g' \
    -e 's#((authorization|cookie)["'"'"']?[ =:]+)((bearer|basic|token|digest|apikey) +)?[^ ]+#\1***#gI' \
    -e 's#(( -[a-zA-Z]*[uU]|--user|--proxy-user)[ =]?[^ :]+:)[^ ]+#\1***#g' \
    -e 's#((mysql|mysqldump|mysqladmin|mariadb)[^|;]* -p)[^ ]+#\1***#g' -e 's#(sshpass +-p *)[^ ]+#\1***#g' -e 's#(pwd=)[^ ]+#\1***#gI' \
    -e 's#(^|[^A-Za-z0-9])(gh[pousr]_|github_pat_|glpat-|sk-|AKIA|ASIA|xox[abeprs]-|AIza)[A-Za-z0-9_-]{10,}#\1\2***#g' \
    -e 's#((pass(word|wd)?|secret|token|api[-_]?key)[^ =:]{0,12}[ =:]+)("[^"]*"?|'"'"'[^'"'"']*'"'"'?|[^ ]+)#\1***#gI'
}
collect() {
  { date -u; uname -a; uptime; [ "$OS" = Darwin ] && sw_vers || cat /etc/os-release; } 2>&1 | part system
  if [ "$OS" = Darwin ]; then
    ps -axo pid,ppid,user,lstart,command | hide | part processes
    lsof -nP -iTCP -iUDP 2>/dev/null | part connections; { who; last -30; } | part logins
    ls -laT /Library/LaunchDaemons /Library/LaunchAgents /Users/*/Library/LaunchAgents /Library/StartupItems 2>/dev/null | part startup
    kmutil showloaded 2>/dev/null | grep -v com.apple | part kernel; dscl . -list /Users UniqueID | awk '$2>=500' | part users; arp -an | part neighbours
    find /tmp/ /private/var/tmp /Users/Shared /Users/*/Downloads /Library/LaunchDaemons /Library/LaunchAgents -xdev -type f -mtime -3 2>/dev/null | head -400 | part recent-files
  else
    ps -eo pid,ppid,user,lstart,args 2>/dev/null | hide | part processes
    if command -v ss >/dev/null 2>&1; then ss -tunap; else cat /proc/net/tcp /proc/net/udp; fi 2>/dev/null | part connections; { who; last -30; } 2>/dev/null | part logins
    { ls -la /etc/cron* /var/spool/cron/* /etc/systemd/system /etc/init.d /home/*/.config/autostart; cat /etc/crontab; } 2>/dev/null | hide | part startup
    cut -d' ' -f1-3 /proc/modules 2>/dev/null | part kernel; awk -F: '$3>=1000||$3==0{print $1,$3,$7}' /etc/passwd | part users; { ip neigh || cat /proc/net/arp; } 2>/dev/null | part neighbours
    find /tmp /var/tmp /dev/shm /home/*/Downloads /etc/systemd/system /etc/cron.d -xdev -type f -mtime -3 2>/dev/null | head -400 | part recent-files
  fi
  finish fixed "Evidence collected"
}
neighbours() { if [ "$OS" = Linux ] && ! command -v arp >/dev/null 2>&1; then { ip neigh || cat /proc/net/arp; } 2>/dev/null; else arp -an; fi | part neighbours; finish fixed "Device list collected"; }

case "$ACTION" in
  block-address|unblock-address|isolate|release) network ;;
  disable-user|enable-user) account ;;
  disable-startup|enable-startup) startup ;;
  collect) collect ;;
  neighbours) neighbours ;;
  rescan) rescan; finish fixed "The agent restarts and scans again" ;;
  update-packages) update_packages ;;
  setting) if fix_setting; then
      case "$TARGET" in pass-*) finish fixed "Set for new accounts. Existing accounts keep their own value, so the check can still fail because of them." ;; esac
      finish fixed "Setting changed and checked"; else finish failed "The setting did not change: $(last_error)"; fi ;;
  quarantine) quarantine ;;
  restore) restore ;;
  stop-process) stop_process ;;
  ping) finish fixed "Remote fixes are ready" "version 3" "$OS" ;;
  *) finish failed "Unknown action" ;;
esac
