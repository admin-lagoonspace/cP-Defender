#!/bin/bash
# SERV-43 round 2, RuleWithdrawal edges.
#   1. operator-taught rows on a known false-positive file: taught on a clean
#      store, and taught AFTER the scanner already auto-learned the same file.
#   2. install.sh --register-only (update path) with no PHP on the box.
#   CACHE=/corpus/r5/zips bash shd_withdraw_edge.sh
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB="$DEST/database/serverscrub.db"
CLI="$DEST/backend/cli/serverscrub.php"; CACHE="${CACHE:-/corpus/r5/zips}"
LEARNED=$DEST/database/learned-signatures.json
/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1; /usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
rows() { python3 -c "
import json,sys
try: d=json.load(open('$LEARNED'))
except Exception: d=[]
d=d if isinstance(d,list) else d.get('signatures',d.get('rows',[]))
print(' '.join(sorted('%s/%s'%(r.get('kind'),(r.get('from') or '-')) for r in d)) or '(empty)')"; }

echo "#### 1a. operator teaches a known-FP file on a clean store (candidate)"
( cd "$SRC" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/i.log 2>&1
F=/home/acct7/public_html/wp-content/plugins/elementor; mkdir -p $(dirname $F); unzip -qo $CACHE/elementor.4.4.2.zip -d $(dirname $F)
UM=$F/core/files/uploads-manager.php
php $CLI learn $UM 2>&1 | tail -1 | cut -c1-160
echo "  before: $(rows)"
php $CLI learned withdraw self_healing_dropper 2>&1 | head -1 | cut -c1-200
echo "  after:  $(rows)"

echo "#### 1b. same file auto-learned first (as v4.39.2 would), then taught by the operator"
mv $LEARNED $(mktemp -d)/ 2>/dev/null
php -r 'require "'$DEST'/backend/config/config.php"; foreach (["Database","Logger","Heuristics","LearnedSignatures"] as $c) require_once SG_ROOT."/backend/lib/$c.php";
        echo "  auto-learn added ", count(LearnedSignatures::learn("'$UM'", "SG.WP.self_healing_dropper")), " row(s)\n";'
php $CLI learn $UM 2>&1 | tail -1 | cut -c1-160
echo "  before: $(rows)"
php $CLI learned withdraw self_healing_dropper 2>&1 | head -1 | cut -c1-200
echo "  after:  $(rows)"

echo "#### 2. --register-only with no PHP on PATH"
B=$(mktemp -d); unzip -q $SRC/dist/serverscrub-4.39.2.zip -d $B
( cd $B/serverscrub && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/i0.log 2>&1
mv $LEARNED $(mktemp -d)/ 2>/dev/null
php -r 'require "'$DEST'/backend/config/config.php"; foreach (["Database","Logger","Heuristics","LearnedSignatures"] as $c) require_once SG_ROOT."/backend/lib/$c.php"; LearnedSignatures::learn("'$UM'", "SG.WP.self_healing_dropper");'
echo "  learned before: $(rows)"
for d in $(ls -A "$SRC"); do case "$d" in database|logs|quarantine|dist|tests|docs|python|php|.git*) continue;; esac; cp -a "$SRC/$d" "$DEST/"; done
PHPDIR=$(mktemp -d); for p in $(command -v php) /usr/local/bin/php; do [ -e "$p" ] && mv "$p" $PHPDIR/; done
command -v php >/dev/null && echo "  php STILL on PATH" || echo "  php removed from PATH"
bash $DEST/install.sh --register-only >/tmp/i2.log 2>&1; echo "  install.sh --register-only exit $?"
sed 's/\x1b\[[0-9;]*m//g' /tmp/i2.log | grep -nE 'Forgetting|Skipping the learned|Could not re-check|PHP|php' | head -8 | cut -c1-180 | sed 's/^/    /'
mv $PHPDIR/php /usr/bin/php 2>/dev/null
echo "  learned after: $(rows)"
