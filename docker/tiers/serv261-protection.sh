#!/usr/bin/env bash
# MAJOR — SERV-261: on a plain-Linux (standalone) install the dashboard's
# Protection tile reads protection/summary through the root panel helper. The
# helper's module list lacked 'protection', so it answered 404 and the tile said
# "Could not check" on every Linux install. Here the REAL helper and the REAL
# router answer it, signed with the install's own session key.
#   1. protection/summary -> 200, success, a list of layers
#   2. a route that always worked (dashboard/stats) still answers, as a control
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_plain p261 "$TIER_IMG_WAF") || { bad "start container"; tier_result; exit 1; }
P=$(tier_pass)
tier_exec "$c" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "standalone install from this tree" || { bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"; tier_result; exit 1; }
tier_exec "$c" "python3 /src/docker/tiers/inner/serv261-summary.py /usr/local/serverscrub owner" > "$TIER_TMP/r.txt" 2>&1
r() { sed -n "s/^RESULT $1=//p" "$TIER_TMP/r.txt" | head -1; }
[[ "$(r dashboard_status)" == "200" ]] && ok "control: dashboard/stats answers 200 through the helper" \
  || bad "control: dashboard/stats -> $(r dashboard_status) ($(tail -2 "$TIER_TMP/r.txt" | tr '\n' ' ' | cut -c1-160))"
[[ "$(r summary_status)" == "200" ]] && ok "protection/summary answers 200 through the real helper (it was 404)" \
  || bad "protection/summary -> $(r summary_status): $(r summary_body)"
[[ "$(r summary_success)" == "True" && "$(r summary_layers)" -ge 1 ]] 2>/dev/null \
  && ok "and the router returns the layer verdicts ($(r summary_layers) layers), so the tile is not 'Could not check'" \
  || bad "summary body has no layers: $(r summary_body)"
tier_result
