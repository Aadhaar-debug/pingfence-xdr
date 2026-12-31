#!/bin/sh
# Installs Pingfence parts on a monitored computer. An administrator runs it with the command shown in the app.
#   pingfence-setup.sh fixes <checksum>      allow remote fixes
#   pingfence-setup.sh recorder <checksum>   record programs, logins and connections (macOS), or commands (Linux with auditd)
#   pingfence-setup.sh no-recorder           remove the recorder
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
umask 022
[ "$(id -u)" = 0 ] || { echo "Run this as an administrator, with sudo."; exit 1; }
case "$(uname -s)" in Darwin) H=/Library/Ossec; MAC=1 ;; *) H=/var/ossec; MAC=0 ;; esac
sum() { if [ $MAC = 1 ]; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -c1-64; }
T=$(mktemp -d) || exit 1; trap 'rm -rf "$T"' EXIT
take() { # name, checksum: copy first, then check the copy, so it cannot be exchanged in between
  # The server only hands out text files, so a program is sent as base64.
  if [ -f "$H/etc/shared/$1.b64" ]; then base64 -d < "$H/etc/shared/$1.b64" > "$T/$1"; else cp "$H/etc/shared/$1" "$T/$1" 2>/dev/null; fi || { echo "The agent has not downloaded $1 yet. Wait a minute and try again."; exit 1; }
  [ "$(sum "$T/$1")" = "$2" ] || { echo "$1 is not the version this app expects. Wait a minute for the agent to download it, then try again."; exit 1; }
}
put() { # file, group, mode, target: exchange it in one step, so nobody ever runs half a file
  n=$(mktemp "$H/.pingfence.XXXXXX") && install -o root -g "$2" -m "$3" "$1" "$n" && mv -f "$n" "$4" || { rm -f "$n"; return 1; }
}
DIR="/Library/Application Support/PingfenceXDR"; ID=ai.pingfence.sensor; PLIST=/Library/LaunchDaemons/$ID.plist; RULES=/etc/audit/rules.d/pingfence.rules
case "$1" in
  fixes)
    take pingfence-fix.sh "$2"
    put "$T/pingfence-fix.sh" wazuh 750 "$H/active-response/bin/pingfence-fix" && echo "Done. Remote fixes are allowed on this computer." ;;
  recorder)
    if [ $MAC = 1 ]; then
      take pingfence-sensor "$2"
      install -d -o root -g wheel -m 755 "$DIR" && put "$T/pingfence-sensor" wheel 755 "$DIR/pingfence-sensor" || exit 1
      touch "$H/logs/pingfence-sensor.log" && chown root:wazuh "$H/logs/pingfence-sensor.log" && chmod 640 "$H/logs/pingfence-sensor.log"
      cat > "$T/plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$ID</string>
  <key>ProgramArguments</key><array><string>$DIR/pingfence-sensor</string></array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>30</integer>
  <key>ProcessType</key><string>Background</string><key>LowPriorityIO</key><true/>
</dict></plist>
P
      # An update restarts the recorder. It is not taken away first: that would look like somebody turning it off.
      if cmp -s "$T/plist" $PLIST && launchctl print system/$ID >/dev/null 2>&1; then launchctl kickstart -k system/$ID
      else launchctl bootout system/$ID 2>/dev/null; install -o root -g wheel -m 644 "$T/plist" $PLIST && sleep 1 && launchctl bootstrap system $PLIST; fi || { echo "The recorder could not be started."; exit 1; }
      sleep 4
      if tail -3 "$H/logs/pingfence-sensor.log" | grep -q '"event":"permission"'; then
        echo "One step is left: macOS must allow it. Open System Settings, Privacy & Security, Full Disk Access."
        echo "Switch on pingfence-sensor. After an update macOS switches it off again. If it looks on already, switch it off and on."
        echo "If it is not in the list: press +, then Shift-Command-G, and paste this path:"; echo "$DIR/pingfence-sensor"
        echo "It starts by itself within two minutes."
      else echo "Done. The recorder is running."; fi
    else
      command -v auditctl >/dev/null 2>&1 || { if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y auditd; elif command -v dnf >/dev/null 2>&1; then dnf -y install audit; else yum -y install audit; fi; } >/dev/null 2>&1
      command -v auditctl >/dev/null 2>&1 || { echo "The audit service could not be installed."; exit 1; }
      auditctl -s >/dev/null 2>&1 || { echo "This computer does not allow recording. That is normal inside a container: install the recorder on its host."; exit 1; }
      mkdir -p /etc/audit/rules.d
      cat > $RULES <<R
## Pingfence XDR: commands of people who are logged in, and programs started from temporary folders
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F dir=/tmp -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F dir=/var/tmp -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F dir=/dev/shm -k audit-wazuh-c
R
      chmod 640 $RULES; if command -v augenrules >/dev/null 2>&1; then augenrules --load; else auditctl -R $RULES; fi >/dev/null 2>&1
      auditctl -l | grep -q audit-wazuh-c && echo "Done. Commands are recorded." || { echo "The recording rules were not accepted."; exit 1; }
    fi ;;
  no-recorder)
    if [ $MAC = 1 ]; then launchctl bootout system/$ID 2>/dev/null; rm -f $PLIST "$DIR/pingfence-sensor"; else rm -f $RULES; augenrules --load >/dev/null 2>&1; auditctl -D -k audit-wazuh-c >/dev/null 2>&1; fi
    echo "The recorder was removed." ;;
  *) echo "Unknown step"; exit 1 ;;
esac
