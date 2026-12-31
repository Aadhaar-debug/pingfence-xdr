#!/bin/bash
# Runs the remote fix script as root in throwaway containers, with normal requests and with attacks.
# Needs Docker and the internet (packages are installed inside the containers only).
cd "$(dirname "$0")/../.." || exit 1
IMAGE="${1:-ubuntu:24.04}"; FIX="$PWD/Resources/stack/response/pingfence-fix.sh"
docker run --rm -i --cap-add NET_ADMIN -m 400m -v "$FIX":/fix.sh:ro "$IMAGE" bash -s <<'T'
export DEBIAN_FRONTEND=noninteractive; (apt-get update && apt-get install -y nftables iproute2 procps) >/dev/null 2>&1
H=/var/ossec; S=$H/pingfence; L=$H/logs/active-responses.log; mkdir -p $H/active-response/bin $H/logs $H/etc $H/bin
echo '<address>192.0.2.10</address>' > $H/etc/ossec.conf; install -m 750 /fix.sh $H/active-response/bin/pingfence-fix; n=0; bad=0
go() { n=$((n+1)); ID=test-$n-xxxx; timeout 60 $H/active-response/bin/pingfence-fix --worker $ID "$1" "$(printf %s "$2" | base64 -w0 | tr '/+' '_-')"; R=$(grep "\"id\":\"$ID\"" $L | grep '"kind":"fix"' | grep -v '"running"' | tail -1); }
ok() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1   $R"; bad=$((bad+1)); fi; }
says() { case "$R" in *"$1"*) return 0;; esac; return 1; }
hash() { sha256sum < "$1" | cut -c1-64; }
useradd -m bob; useradd -m -G sudo ann; useradd -m -G sudo dan; useradd -r svc; for u in bob ann dan; do echo "$u:Test-1234x" | chpasswd; done

mkdir /tmp/work; echo payload > /tmp/work/x; chown -R bob /tmp/work; go quarantine "$(hash /tmp/work/x):/tmp/work/x"; Q=$ID
ok "quarantine moves the file" 'says fixed && [ ! -e /tmp/work/x ]'
mv /tmp/work /tmp/work2; ln -s /etc /tmp/work; go restore $Q; ok "restore through an exchanged folder is refused" 'says failed && [ ! -e /etc/x ] && [ -f $S/quarantine/$Q.file ]'
rm /tmp/work; mv /tmp/work2 /tmp/work; ln -s /etc/newfile /tmp/work/x; go restore $Q; ok "restore over a link is refused" 'says failed && [ ! -e /etc/newfile ]'
rm /tmp/work/x; go restore $Q; ok "restore works" 'says fixed && [ "$(cat /tmp/work/x)" = payload ] && [ "$(stat -c %U /tmp/work/x)" = bob ]'
f=$'/tmp/work/a\\b "c"\n d'; echo 1 > "$f"; go quarantine "$(hash "$f"):$f"; ok "odd file names" 'says fixed && [ ! -e "$f" ]'
ln -s /etc/passwd /tmp/work/l; go quarantine "$(hash /etc/passwd):/tmp/work/l"; ok "a link is refused" 'says failed'
go quarantine "$(hash /etc/hostname):/etc/hostname"; ok "a system file is refused" 'says failed && [ -f /etc/hostname ]'
echo 2 > /tmp/work/s; chmod 4755 /tmp/work/s; ln /tmp/work/s /tmp/work/s2; go quarantine "$(hash /tmp/work/s):/tmp/work/s"; ok "a second name keeps its mode" '[ "$(stat -c %a /tmp/work/s2)" = 4755 ]'; go restore $ID; ok "the full mode comes back" '[ "$(stat -c %a /tmp/work/s)" = 4755 ]'

go block-address $'8.8.8.8\n0.0.0.0/0'; ok "address with a second line is refused" 'says "Not a valid"'
go block-address "$(hostname -I | cut -d' ' -f1)"; ok "own address is refused" 'says "own address"'
go block-address 192.0.2.10; ok "server address is refused" 'says "Pingfence server"'
nft add table inet other; go block-address 203.0.113.9; ok "block" 'says fixed && nft list table inet pingfence | grep -q 203.0.113.9'
go unblock-address 203.0.113.9; ok "unblock" 'says fixed && ! nft list table inet pingfence | grep -q 203.0.113.9'
printf '127.0.0.1 localhost\n10.9.9.9 last-line' > /etc/hosts; echo '<address>localhost</address>' > $H/etc/ossec.conf; go isolate ''; ok "isolate" 'says fixed && nft list table inet pingfence | grep -q drop'
go release ''; ok "release, hosts file and other tables untouched" 'says fixed && grep -q "10.9.9.9 last-line" /etc/hosts && ! grep -q pingfence /etc/hosts && nft list tables | grep -q "inet other"'
mv $(command -v nft) /root/nft; go isolate ''; ok "isolate without nftables leaves no state" 'says nftables && [ ! -e $S/isolated ]'; mv /root/nft /usr/sbin/nft

go disable-user svc; ok "system account is protected" 'says protected'; go disable-user nobody; ok "nobody is protected" 'says protected'
go disable-user bob; ok "lock" 'says "locked and signed out" && passwd -S bob | grep -q " L "'
usermod -U -e "" bob; go disable-user bob; ok "lock again after a hand unlock" 'says "locked and signed out" && passwd -S bob | grep -q " L "'
go enable-user bob; ok "unlock" 'says fixed && passwd -S bob | grep -q " P " && chage -l bob | grep -q "Account expires.*never"'
passwd -l bob >/dev/null; go disable-user bob; go enable-user bob; ok "a lock made by hand stays" 'says fixed && passwd -S bob | grep -q " L "'
usermod -L ann; go disable-user dan; ok "last usable administrator is protected" 'says "only administrator"'
useradd -m eve; echo "eve ALL=(ALL) ALL" > /etc/sudoers.d/eve 2>/dev/null || { mkdir -p /etc/sudoers.d; echo "eve ALL=(ALL) ALL" > /etc/sudoers.d/eve; }; echo "eve:Test-1234x" | chpasswd; go disable-user dan; ok "an administrator from sudoers.d counts" 'says "locked and signed out"'
go disable-user eve; ok "last administrator from sudoers.d is protected" 'says "only administrator"'

cp $(command -v sleep) /tmp/averyverylongprocessname; /tmp/averyverylongprocessname 300 & p=$!; go stop-process "$p:averyverylongprocessname"; ok "stop, long name" 'says "Process stopped"'
sleep 6 & w=$!; mkdir $S/lock; cp /bin/bash /tmp/pf--worker; (exec -a 'x --worker' sleep 6) & echo $! > $S/lock/pid; go ping ''; ok "a waiting fix says so and then runs" 'says fixed && grep "$ID" $L | grep -q "Waiting for another"'; wait $w
sleep 300 & p=$!; go stop-process "$p:sleep"; ok "stop" 'says "Process stopped"'; go stop-process "1:bash"; ok "process 1 is protected" 'says failed'
python=1; mkdir -p $S/lock; echo 1 > $S/lock/pid; go ping ''; ok "lock with a reused number is taken over" 'says "are ready"'
mkdir $S/lock; touch -d '2 minutes ago' $S/lock; go ping ''; ok "lock without a number is taken over" 'says "are ready"'
bash -c 'exec -a "tool --password hunter2 -u me:hunter3 https://a:hunter4@x Authorization: Bearer hunter5" sleep 40' & sleep 0.3; echo '* * * * * root x --token=hunter6 # ' >> /etc/crontab; go collect ''; ok "evidence hides secrets" 'says fixed && ! grep "$ID" $L | grep -q hunter && grep "$ID" $L | grep -q "password \*\*\*"'
go setting pass-max-days; ok "setting" 'says fixed && grep -q "^PASS_MAX_DAYS.365" /etc/login.defs'
go update-packages 'x;touch /tmp/pwn'; ok "package name with a command is refused" 'says failed && [ ! -e /tmp/pwn ]'
(for i in 1 2 3 4; do $H/active-response/bin/pingfence-fix --worker many-$i-xxxx ping '' & done; wait); ok "four at once" '[ $(grep "many-" $L | grep -c "are ready") = 4 ]'
mv /etc/apt /root/apt; mkdir -p /etc/apt; echo 'deb [trusted=yes] http://127.0.0.1:9/ x main' > /etc/apt/sources.list; go update-packages bash; ok "no contact with the update server is said" 'says "Could not read the update list"'
echo "$bad failed"; exit $bad
T
