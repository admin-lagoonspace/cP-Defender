#!/usr/bin/env bash
# MAJOR — every supported distribution installs, detects, keeps genuine files,
# and uninstalls clean. AlmaLinux 8/9, Rocky 8/9, Debian 12/13, Ubuntu
# 22.04/24.04, bare images, dependencies from the distribution (network
# needed). ~5-8 min per image, run 4 at a time.
# Checks: install rc 0; PHP >= 7.4; no mail server or web server pulled in;
# CLI starts; EICAR + a web shell detected; a genuine plugin file neither
# flagged nor changed; WAF not offered without Apache; uninstall rc 0 and
# nothing left.
# Not covered here: systemd (bare images have none: the panel is "started
# without systemd"); systemd is exercised on AlmaLinux 8 by the other scenarios.
. "$(dirname "$0")/lib.sh"
P=$(tier_pass)
IMAGES="${TIER_LINUX_IMAGES:-almalinux:8 almalinux:9 rockylinux/rockylinux:8 rockylinux/rockylinux:9 debian:12 debian:13 ubuntu:22.04 ubuntu:24.04}"
run_one() {
  local img=$1 n; n=$(echo "$img" | tr '/:.' '___')
  timeout 1500 docker run --rm --name "${TIER_TAG}-$n" --hostname "$n" "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" \
    "$img" bash /src/docker/tiers/inner/linux-one.sh "$P" > "$TIER_TMP/lin-$n.txt" 2>&1
}
running=0
for img in $IMAGES; do
  echo "${TIER_TAG}-$(echo "$img" | tr '/:.' '___')" >> "$TIER_TMP/.containers"
  run_one "$img" & running=$((running + 1))
  if [[ $running -ge 4 ]]; then wait -n; running=$((running - 1)); fi
done
wait
for img in $IMAGES; do
  n=$(echo "$img" | tr '/:.' '___'); f="$TIER_TMP/lin-$n.txt"
  r(){ awk -v k="$1" '$1=="R" && $2==k {sub(/^R [^ ]+ ?/,""); print; exit}' "$f"; }
  os=$(r os); [[ -n "$os" ]] || os=$img
  [[ "$(r install)" == 0 ]] || { bad "$os: install failed ($(tail -3 "$TIER_TMP/install-$n.log" 2>/dev/null | tr '\n' ' ' | cut -c1-150))"; continue; }
  probs=()
  [[ "$(r php_id)" -ge 70400 ]] 2>/dev/null || probs+=("PHP $(r php_id) < 7.4")
  [[ -z "$(r unwanted | tr -d ' ')" ]] || probs+=("pulled in: $(r unwanted)")
  [[ "$(r cli)" == ok ]] || probs+=("CLI broken")
  [[ "$(r detected)" == 2 ]] || probs+=("detected $(r detected)/2")
  [[ "$(r genuine_flagged)" == 0 && "$(r genuine_intact)" == yes ]] || probs+=("genuine file flagged $(r genuine_flagged) intact $(r genuine_intact)")
  [[ "$(r waf_offered)" == '"can_install":false' ]] || probs+=("WAF offered without Apache ($(r waf_offered))")
  [[ "$(r uninstall)" == 0 ]] || probs+=("uninstall rc $(r uninstall)")
  [[ -z "$(r left | tr -d ' ')" ]] || probs+=("left: $(r left)")
  [[ ${#probs[@]} -eq 0 ]] && ok "$os: install $(r install_secs)s, detects, genuine untouched, uninstalls clean" || bad "$os: ${probs[*]}"
done
tier_result
