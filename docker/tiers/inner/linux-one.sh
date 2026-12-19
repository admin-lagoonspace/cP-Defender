#!/usr/bin/env bash
# inner: install from /src on a bare distribution image, detect, uninstall.
# Prints "R key value" lines for linux-matrix.sh. $1 = admin password.
P=$1; D=/usr/local/serverscrub; CLI="php $D/backend/cli/serverscrub.php"
pk(){ { command -v dpkg >/dev/null && dpkg -l | awk '/^ii/{print $2}'; command -v rpm >/dev/null && rpm -qa --qf '%{NAME}\n'; } | sort; }
mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git --exclude=./dist -cf - . | tar -xf - -C /w
cd /w && { [ ! -s /t/crlf.txt ] || tr -d "\r" < /t/crlf.txt | xargs -r sed -i "s/\r$//"; }
cd /w; t0=$(date +%s); bash install.sh --mode standalone --admin-user owner --admin-pass "$P" </dev/null >/t/install-$(hostname).log 2>&1; echo "R install $?"
echo "R install_secs $(( $(date +%s) - t0 ))"
echo "R os $(. /etc/os-release; echo $ID-$VERSION_ID)"
echo "R php_id $(php -r 'echo PHP_VERSION_ID;' 2>/dev/null)"
echo "R unwanted $(pk | grep -xE 'exim|exim4|exim4-base|exim4-daemon-light|httpd|apache2|apache2-bin|postfix|sendmail' | tr '\n' ' ')"
echo "R cli $($CLI version >/dev/null 2>&1 && echo ok || echo broken)"
H=/home/sgt/public_html; mkdir -p $H/wp-content/plugins/x
{ echo WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FS | base64 -d; echo LVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo= | base64 -d; } > $H/eicar.com
printf '<?php @%s(%s($_POST["z"])); ?>\n' "ev""al" "base64_dec""ode" > $H/wp-content/plugins/x/shell.php
printf '<?php\n/* Plugin Name: Hello */\nfunction sgt_hello() { return "hello"; }\n' > $H/wp-content/plugins/x/hello.php
g0=$(sha256sum $H/wp-content/plugins/x/hello.php | cut -c1-64)
$CLI scan $H >/dev/null 2>&1
sq() { php -r '$d=new PDO("sqlite:".$argv[1]); $d->setAttribute(PDO::ATTR_TIMEOUT,5); echo $d->query($argv[2])->fetchColumn();' "$D/database/serverscrub.db" "$1" 2>/dev/null; }
for i in $(seq 1 60); do n=$(sq "select count(distinct file_path) from threats" 2>/dev/null); [ "${n:-0}" -ge 2 ] && break; sleep 3; done
echo "R detected $(sq "select count(distinct file_path) from threats where file_path like '%eicar.com' or file_path like '%shell.php'")"
echo "R genuine_flagged $(sq "select count(*) from threats where file_path like '%hello.php'")"
echo "R genuine_intact $([ "$(sha256sum $H/wp-content/plugins/x/hello.php | cut -c1-64)" = "$g0" ] && echo yes || echo no)"
echo "R waf_offered $(bash /src/docker/tiers/inner/waf-php.sh status | grep -o '"can_install":[a-z]*')"
bash $D/uninstall.sh </dev/null >/t/uninstall-$(hostname).log 2>&1; echo "R uninstall $?"
echo "R left $(ls -d $D /etc/serverscrub /etc/cron.d/serverscrub* /usr/local/lib/serverscrub-panel /usr/local/bin/serverscrub 2>/dev/null | tr '\n' ' ')"
