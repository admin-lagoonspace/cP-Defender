#!/usr/bin/env bash
# MAJOR — an operator's unsaved firewalld rules survive install, blocking,
# unblocking and uninstall.
#
# Shakaal, 16 Dec 2026 (4.41.1 minor): `firewall-cmd --add-port=...` without
# --permanent was gone after install, because every ServerScrub firewalld
# change ended in `firewall-cmd --reload`, which replaces the running rules
# with the saved ones. Now the saved and running sets are changed directly;
# the one reload the ipset needs is refused, with the reason, while unsaved
# rules exist. AlmaLinux 8 + systemd + firewalld on nftables.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
srv=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd fwd --cap-add NET_ADMIN) || { bad "server container"; tier_result; exit 1; }
sleep 5
tier_exec "$srv" "dnf -y -q install firewalld iptables nftables >/t/fwd-dnf.log 2>&1 && systemctl start firewalld && firewall-cmd -q --permanent --add-service=http && firewall-cmd -q --reload" \
  && ok "firewalld running" || bad "firewalld could not be set up: $(tail -2 "$TIER_TMP/fwd-dnf.log" | tr '\n' ' ' | cut -c1-150)"
unsaved() { tier_exec "$srv" "firewall-cmd --list-ports" | grep -qw 8443/tcp; }
tier_exec "$srv" "firewall-cmd -q --add-port=8443/tcp"   # the operator's rule, NOT saved
check "the operator's unsaved rule is running" unsaved
P=$(tier_pass)
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/fwd-install.log 2>&1" \
  && ok "install from this tree" || bad "install: $(tail -3 "$TIER_TMP/fwd-install.log" | tr '\n' ' ' | cut -c1-200)"
check "after install: the unsaved rule is still running" unsaved
out=$(tier_exec "$srv" "php /usr/local/serverscrub/backend/cli/serverscrub.php firewall block 203.0.113.77 sgtier 2>&1; php /usr/local/serverscrub/backend/cli/serverscrub.php firewall unblock 203.0.113.77 2>&1")
check "after a block and an unblock: the unsaved rule is still running" unsaved
echo "$out" | grep -qiE "not saved|runtime-to-permanent|blocked" && ok "the block either worked or said why it could not" || bad "block gave no reason: $(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-160)"
tier_exec "$srv" "bash /usr/local/serverscrub/uninstall.sh </dev/null >/t/fwd-uninstall.log 2>&1" && ok "uninstall.sh exits 0" || bad "uninstall.sh failed: $(tail -2 "$TIER_TMP/fwd-uninstall.log" | tr '\n' ' ' | cut -c1-160)"
check "after uninstall: the unsaved rule is still running" unsaved
[[ "$(tier_exec "$srv" "systemctl is-active firewalld")" == active ]] && ok "after uninstall: firewalld still active" || bad "after uninstall: firewalld not active"
tier_exec "$srv" "firewall-cmd -q --reload && firewall-cmd --state" | grep -q running && ok "after uninstall: firewalld reloads cleanly (no dangling sg_deny)" || bad "after uninstall: firewalld reload fails"
tier_result
