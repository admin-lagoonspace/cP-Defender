#!/usr/bin/env bash
# Shakaal 63: under CSF or firewalld, port scans are read from the firewall's own
# drop log, its settings and rules are never changed, and with drop logging off
# the panel says scans are not seen.
#
# NG_FW=csf (default) or NG_FW=firewalld.
#
# CSF: CSF-shaped rules (LOGDROPIN: LOG "Firewall: *TCP_IN Blocked* " limited
# 30/min burst 5, then DROP), /etc/csf/csf.conf and the csf stub. firewalld:
# the real package, the operator turning LogDenied on.
#
# THE KERNEL LOG LINE IS A STAND-IN. This kernel (WSL2) does not write
# netfilter LOG lines from a container's network namespace (no
# nf_log_all_netns), so /t/droplog.py watches the real traffic (tcpdump) and
# writes, for each SYN to a port the rules drop, the line the kernel would
# write, with CSF's rate limit, into /dev/kmsg (Shakaal 64: the product reads
# only the kernel ring buffer and the journal's kernel transport). Root writing
# /dev/kmsg is user facility, so ng() sets FirewallEngine::$kmsgAnyFacility,
# a test-only switch. The packets, drops, nmap and product are real.
# An account's `logger -t kernel` line is also written and must not count.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
FW=${NG_FW:-csf}
net=$(tier_network net) || { bad "docker network"; tier_result; exit 1; }
peer=$(tier_run_plain peer "$TIER_IMG_TEST" --network "$net" --cap-add NET_ADMIN --cap-add NET_RAW) || { bad "peer"; tier_result; exit 1; }
srv=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd srv --network "$net" --cap-add NET_ADMIN) || { bad "server"; tier_result; exit 1; }
sleep 5; P=$(tier_pass); I=/usr/local/serverscrub
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install" || bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"
PIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$peer")
SIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$srv")
echo "   peer $PIP server $SIP ($FW)"
SP="21 22 25 80 110 143 443 465 587 993 995"

cat > "$TIER_TMP/listen.py" <<'PY'
import socket, sys, threading, time
def serve(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', p)); s.listen(128)
    while True:
        c, _ = s.accept(); c.close()
for p in map(int, sys.argv[1:]): threading.Thread(target=serve, args=(p,), daemon=True).start()
while True: time.sleep(60)
PY
cat > "$TIER_TMP/droplog.py" <<'PY'
# Stand-in for the kernel's netfilter LOG line (see ng-fwlog.sh). Python 3.6.
import re, subprocess, sys, time, datetime
fw, dst, allowed = sys.argv[1], sys.argv[2], set(map(int, sys.argv[3:]))
prefix = 'Firewall: *TCP_IN Blocked* ' if fw == 'csf' else 'filter_IN_public_REJECT: '
tokens, last = 5.0, time.time()           # CSF: -m limit --limit 30/m --limit-burst 5
p = subprocess.Popen(['tcpdump', '-l', '-n', '-tt', '-i', 'eth0',
                      'dst host %s and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' % dst],
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
rx = re.compile(r'IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):')
with open('/dev/kmsg', 'w') as out:
    for line in p.stdout:
        m = rx.search(line)
        if not m or int(m.group(4)) in allowed:
            continue
        now = time.time()
        if fw == 'csf':
            tokens = min(5.0, tokens + (now - last) * 0.5); last = now
            if tokens < 1:
                continue
            tokens -= 1
        ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f+00:00')
        out.write('<4>%sIN=eth0 OUT= MAC=02:42:00:00:00:02 SRC=%s DST=%s LEN=44 TOS=0x00 PREC=0x00 TTL=40 '
                  'ID=1 PROTO=TCP SPT=%s DPT=%s WINDOW=1024 RES=0x00 SYN URGP=0\n'
                  % (prefix, m.group(1), m.group(3), m.group(2), m.group(4)))
        out.flush()
PY
docker cp "$(cygpath -m "$TIER_TMP/listen.py" 2>/dev/null || echo "$TIER_TMP/listen.py")" "$srv:/listen.py"
tier_exec "$srv" "(setsid python3 /listen.py $SP </dev/null >/dev/null 2>&1 &)"
tier_exec "$srv" "dnf -y -q install tcpdump iptables nftables >/dev/null 2>&1; command -v tcpdump iptables nft | wc -l" | sed 's/^/   tools: /'
tier_exec "$srv" "php -r \"define('SG_ROOT','$I'); require '$I/backend/config/config.php'; require_once '$I/backend/lib/Database.php'; Database::setSetting('ng_scan_ports','3'); Database::setSetting('ng_scan_enabled','1');\""

if [[ $FW == csf ]]; then
  tier_exec "$srv" "mkdir -p /etc/csf && printf 'TESTING = \"0\"\nDROP_LOGGING = \"1\"\nDROP_NOLOG = \"67,68\"\n' > /etc/csf/csf.conf && install -m 755 /w/docker/csf-stub.sh /usr/sbin/csf
    iptables -N LOGDROPIN && iptables -A LOGDROPIN -p tcp -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_IN Blocked* '
    iptables -A LOGDROPIN -j DROP && iptables -A INPUT -i lo -j ACCEPT && iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    for p in $SP; do iptables -A INPUT -p tcp --dport \$p -j ACCEPT; done; iptables -A INPUT -p tcp -j LOGDROPIN; echo rules \$(iptables -S | wc -l)" | sed 's/^/   csf: /'
  snap(){ tier_exec "$srv" "{ md5sum /etc/csf/csf.conf; iptables-save | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//'; nft list ruleset 2>/dev/null | grep -v counter; wc -l < /var/log/serverscrub-csf-stub.log 2>/dev/null; } | md5sum"; }
  logoff(){ tier_exec "$srv" "sed -i 's/^DROP_LOGGING = .*/DROP_LOGGING = \"0\"/' /etc/csf/csf.conf"; }
else
  tier_exec "$srv" "dnf -y -q install firewalld >/dev/null 2>&1 && systemctl start firewalld && for p in $SP; do firewall-cmd -q --add-port=\$p/tcp; done; firewall-cmd -q --set-log-denied=all; firewall-cmd --get-log-denied; systemctl is-active firewalld" | sed 's/^/   firewalld: /'
  snap(){ tier_exec "$srv" "{ find /etc/firewalld -type f -exec md5sum {} + | sort; firewall-cmd --list-all-zones; firewall-cmd --get-log-denied; nft list ruleset 2>/dev/null | grep -v counter; } | md5sum"; }
  logoff(){ tier_exec "$srv" "firewall-cmd -q --set-log-denied=off; firewall-cmd --get-log-denied"; }
fi
docker cp "$(cygpath -m "$TIER_TMP/droplog.py" 2>/dev/null || echo "$TIER_TMP/droplog.py")" "$srv:/droplog.py"
tier_exec "$srv" "touch /var/log/messages; (setsid python3 /droplog.py $FW $SIP $SP </dev/null >/dev/null 2>&1 &)"
ng(){ tier_exec "$srv" "cd $I && php -r 'define(\"SG_ROOT\",\"$I\"); require \"backend/config/config.php\"; foreach (glob(\"backend/lib/*.php\") as \$f) require_once \$f; FirewallEngine::\$kmsgAnyFacility=true; \$r=NetworkGuard::run(); echo json_encode([\"backend\"=>FirewallEngine::detect(),\"sp\"=>\$r[\"scan\"][\"ports\"]??[],\"vis\"=>\$r[\"scan\"][\"visibility\"]??null]);' 2>&1 | tail -1"; }
sleep 3
before=$(snap)
p0=$(ng); echo "   before the scan: $p0"
[[ "$p0" == *"\"backend\":\"$FW\""* ]] && ok "$FW: detected as the firewall that owns the rules" || bad "$FW not detected: $p0"
[[ "$p0" == *'"seen":true'* ]] && ok "$FW: drop logging on, the panel says scans are seen" || bad "$FW: visibility wrong: $p0"
docker exec "$peer" bash -c "command -v nmap >/dev/null || dnf -y -q install nmap >/dev/null 2>&1; nmap -sS -Pn -p 1-4000 -T4 $SIP >/dev/null 2>&1; echo scanned" | sed 's/^/   /'
sleep 2
tier_exec "$srv" "dmesg | grep -c 'DST=$SIP'" | sed 's/^/   drop-log lines in the ring buffer: /'
tier_exec "$srv" "dnf -y -q install rsyslog util-linux >/dev/null 2>&1; systemctl start rsyslog 2>/dev/null; useradd -m cust1 2>/dev/null; for p in 23 81 110 135 139 445 1433 3389; do su cust1 -c \"logger -t kernel 'Firewall: *TCP_IN Blocked* IN=eth0 OUT= MAC=00 SRC=9.9.9.9 DST=$SIP LEN=44 TTL=40 PROTO=TCP SPT=40000 DPT=\$p WINDOW=1024 RES=0x00 SYN URGP=0'\"; done; sleep 1; grep -c 9.9.9.9 /var/log/messages 2>/dev/null || echo 0" | sed 's/^/   account logger lines in messages: /'
s1=$(ng); echo "   right after nmap -sS: $s1"
[[ "$s1" == *"\"$PIP\""* ]] && ok "$FW: nmap -sS seen from the drop log" || bad "$FW: nmap -sS NOT seen: $s1"
[[ "$s1" != *'9.9.9.9'* ]] && ok "$FW: an account's logger -t kernel lines are not probes" || bad "$FW: ACCOUNT INJECTED 9.9.9.9: $s1"
after=$(snap)
[[ "$before" == "$after" ]] && ok "$FW: its rules and settings are exactly as before (never changed)" || bad "$FW: firewall rules or settings changed by ServerScrub"
logoff | sed 's/^/   logging now: /'
s2=$(ng); echo "   logging off: $s2"
[[ "$s2" == *'"seen":false'* && "$s2" == *'Port scans are not seen'* ]] && ok "$FW: drop logging off, the panel says plainly scans are not seen" || bad "$FW: logging off not said: $s2"
docker exec "$peer" bash -c "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$SIP:80/ || true" | sed 's/^/   peer still reaches port 80: /'; echo
tier_result
