#!/usr/bin/env bash
# CRITICAL — install, protect, uninstall: the server is still reachable and
# Apache still starts.
#
# 4.40.3: uninstall killed the test server's network (firewall torn down into a
# DROP policy). AlmaLinux 8 + systemd + httpd + mod_security, on a private
# docker network with a peer container standing in for "the internet":
#   before / after install / after uninstall: the peer reaches this server's
#   web port and this server reaches the peer; iptables/nft policies stay
#   ACCEPT; nothing named serverscrub is left in iptables, nft, ipset, cron,
#   systemd or Apache's config; apachectl -t still passes; data dirs removed.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
net=$(tier_network net) || { bad "docker network"; tier_result; exit 1; }
peer=$(tier_run_plain peer "$TIER_IMG_TEST" --network "$net") || { bad "peer container"; tier_result; exit 1; }
srv=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd srv --network "$net" --cap-add NET_ADMIN) || { bad "server container"; tier_result; exit 1; }
sleep 5
docker exec "$peer" bash -c 'mkdir -p /pw && echo peer-ok > /pw/index.html && cd /pw && (setsid python3 -m http.server 8088 >/dev/null 2>&1 &)'
tier_exec "$srv" "mkdir -p /var/www/html && echo server-ok > /var/www/html/index.html && systemctl start httpd" >/dev/null 2>&1
# A minimal AlmaLinux server has firewalld on nftables; that is what 4.40.3 tore down.
tier_exec "$srv" "dnf -y -q install firewalld iptables nftables >/t/dnf.log 2>&1 && systemctl start firewalld && firewall-cmd -q --permanent --add-service=http && firewall-cmd -q --reload" \
  && ok "firewalld running, http allowed (the server shape of the 4.40.3 incident)" || bad "firewalld could not be set up: $(tail -2 "$TIER_TMP/dnf.log" | tr '\n' ' ' | cut -c1-150)"
fwd_after() { tier_exec "$srv" "systemctl is-active firewalld"; }
P=$(tier_pass)
reach() {  # both directions, by name on the private network; says which side failed
  local in out
  in=$(docker exec "$peer" curl -s -m 5 -w ' %{http_code}' "http://$srv/" 2>&1 | tr -d "\n")
  out=$(docker exec "$srv" curl -s -m 5 -w ' %{http_code}' "http://$peer:8088/" 2>&1 | tr -d "\n")
  [[ "$in" == "server-ok 200" && "$out" == "peer-ok 200" ]] && return 0
  echo "     inbound (peer -> server:80): '${in}'   outbound (server -> peer:8088): '${out}'"; return 1
}
policies() { tier_exec "$srv" "iptables -S 2>/dev/null | grep -E '^-P (INPUT|OUTPUT|FORWARD) DROP' | wc -l"; }
check "before install: the network works both ways" reach
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install from this tree" || bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"
tier_exec "$srv" "php /usr/local/serverscrub/backend/cli/serverscrub.php waf mode on; php /usr/local/serverscrub/backend/cli/serverscrub.php firewall block 203.0.113.77 sgtier" >/dev/null 2>&1
check "installed and protecting (WAF on, one address blocked): the network works both ways" reach
tier_exec "$srv" "{ iptables -S; nft list ruleset; } 2>/dev/null | grep -iE \"drop|reject\" | head -12" > "$TIER_TMP/fw-installed.txt"; sed "s/^/     fw: /" "$TIER_TMP/fw-installed.txt" | head -12
tier_exec "$srv" "apachectl -t" >/dev/null 2>&1 && ok "installed: Apache accepts its configuration" || bad "installed: apachectl -t fails"
tier_exec "$srv" "bash /usr/local/serverscrub/uninstall.sh </dev/null >/t/uninstall.log 2>&1"; urc=$?
[[ $urc -eq 0 ]] && ok "uninstall.sh exits 0" || bad "uninstall.sh exit $urc: $(sed 's/\x1b\[[0-9;]*m//g' "$TIER_TMP/uninstall.log" | grep -E '✖|rror' | head -2 | tr '\n' ' ' | cut -c1-160)"
check "after uninstall: the network works both ways" reach
[[ "$(fwd_after)" == active ]] && ok "after uninstall: firewalld still active (not stopped or masked)" || bad "after uninstall: firewalld is $(fwd_after)"
[[ "$(policies)" == 0 ]] && ok "after uninstall: no DROP policy on INPUT/OUTPUT/FORWARD" || bad "after uninstall: $(policies) chain(s) left with a DROP policy"
left=$(tier_exec "$srv" "{ iptables-save 2>/dev/null; ip6tables-save 2>/dev/null; nft list ruleset 2>/dev/null; ipset list -n 2>/dev/null; } | grep -ciE 'serverscrub|sentinel|sg_|SGBLOCK'")
[[ "$left" == 0 ]] && ok "after uninstall: nothing of ours in iptables, nft or ipset" || bad "after uninstall: $left firewall line(s)/set(s) of ours left"
tier_exec "$srv" "apachectl -t" >/dev/null 2>&1 && ok "after uninstall: Apache still accepts its configuration" || bad "after uninstall: apachectl -t FAILS (Apache would not restart)"
tier_exec "$srv" "systemctl restart httpd && curl -s -m 5 http://127.0.0.1/ | grep -q server-ok" && ok "after uninstall: Apache restarts and serves" || bad "after uninstall: Apache does not restart/serve"
inc=$(tier_exec "$srv" "grep -rlis serverscrub /etc/httpd/conf.d /etc/apache2/conf.d 2>/dev/null | wc -l")
[[ "$inc" == 0 ]] && ok "after uninstall: no ServerScrub include left in Apache" || bad "after uninstall: $inc Apache file(s) still mention ServerScrub"
rest=$(tier_exec "$srv" "ls -d /usr/local/serverscrub /etc/serverscrub /etc/cron.d/serverscrub* /etc/systemd/system/serverscrub* /usr/local/bin/serverscrub /usr/local/lib/serverscrub-panel 2>/dev/null | tr '\n' ' '; systemctl list-units --all --no-legend 'serverscrub*' 2>/dev/null | wc -l")
[[ "$rest" == "0" ]] && ok "after uninstall: no install dir, config, cron, unit or command left" || bad "after uninstall, left: $rest"
procs=$(tier_exec "$srv" "ps -eo args | grep -E '/usr/local/serverscrub|monitor\.py|panel_web|panel_helper|serverscrub-av' | grep -vE 'grep|ps -eo' | cut -c1-100")
[[ -z "$procs" ]] && ok "after uninstall: no ServerScrub process running" || bad "after uninstall: ServerScrub process(es) still running: $(echo "$procs" | tr '\n' ';')"
tier_result
