#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════════════
# Administrator watch against real WordPress on a real database (SERV-89 AC1-AC9)
#
#   bash docker/admin-watch/verify.sh [7.4|8.2] [mariadb:10.11|mysql:8.0]
#
# Local Docker only. Builds serverscrub-aw:php<v> (the test image plus
# pdo_mysql) if missing, starts a database and a wp-cli container on a private
# network, installs WordPress sites under /home/<account>/, and replays each
# acceptance case through backend/lib/AdminWatch.php and AdminLockout.php.
# Everything is removed on exit.
# ════════════════════════════════════════════════════════════════════════════
set -euo pipefail
# Git Bash on Windows rewrites /home and /work into C:/Program Files/Git/...
export MSYS_NO_PATHCONV=1

PHPV="${1:-7.4}"
DBIMG="${2:-mariadb:10.11}"
ID="aw$$"
NET="$ID-net"; DBC="$ID-db"; WPC="$ID-wp"; AWC="$ID-aw"; VOL="$ID-home"; WORK="$ID-work"
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${AW_SRC:-$(cd "$HERE/../.." && (pwd -W 2>/dev/null || pwd))}"
PASS=0; FAIL=0

ok()  { echo "PASS $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL $*"; FAIL=$((FAIL+1)); }
is()  { local want="$1" got="$2" what="$3"; if [[ "$want" == "$got" ]]; then ok "$what"; else bad "$what (wanted '$want', got '$got')"; fi; }

cleanup() {
  docker rm -f "$DBC" "$WPC" "$AWC" >/dev/null 2>&1 || true
  docker volume rm -f "$VOL" "$WORK" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! docker image inspect "serverscrub-aw:php$PHPV" >/dev/null 2>&1; then
  docker build -q --build-arg PHP_STREAM="$PHPV" -t "serverscrub-aw:php$PHPV" "$HERE" >/dev/null
fi

docker network create "$NET" >/dev/null
docker volume create "$VOL" >/dev/null
docker volume create "$WORK" >/dev/null
docker run -d --name "$DBC" --network "$NET" --network-alias db \
  -e MARIADB_ROOT_PASSWORD=rootpw -e MYSQL_ROOT_PASSWORD=rootpw "$DBIMG" >/dev/null
docker run -d --name "$WPC" --network "$NET" -v "$VOL:/home" --user root --entrypoint sleep wordpress:cli-php8.2 infinity >/dev/null
docker run -d --name "$AWC" --network "$NET" -v "$VOL:/home" -v "$WORK:/work" -v "$SRC:/src:ro" \
  --entrypoint sleep "serverscrub-aw:php$PHPV" infinity >/dev/null

sql() { docker exec -i "$DBC" sh -c 'if command -v mariadb >/dev/null; then exec mariadb -uroot -prootpw -N -B "$@"; else exec mysql -uroot -prootpw -N -B "$@"; fi' sh "$@" 2>/dev/null; }
wp()  { docker exec -i -w /home "$WPC" wp --allow-root --quiet "$@"; }
weval() { local path="$1"; shift; docker exec -i "$WPC" wp --allow-root --path="$path" eval "$@" 2>/dev/null; }
aw()  { docker exec -i -e AW_SKEW="${AW_SKEW:-0}" "$AWC" php /src/docker/admin-watch/drive.php "$@"; }
# jq-free JSON: q '<php expression over $d>' < json
q()   { docker exec -i "$AWC" php -r '$d = json_decode(stream_get_contents(STDIN), true); echo '"$1"';'; }
round() { aw round /work/roots.txt >/work-round.json 2>/dev/null || true; }
alerts() { aw alerts; }
count_kind() { alerts | q "count(array_filter(\$d, function(\$a){ return \$a['kind']==='$1' && substr(\$a['install_path'], -strlen('$2'))==='$2'; }))"; }
sev_kind()   { alerts | q "implode(',', array_map(function(\$a){return \$a['severity'];}, array_values(array_filter(\$d, function(\$a){ return \$a['kind']==='$1' && substr(\$a['install_path'], -strlen('$2'))==='$2'; }))))"; }
id_kind()    { alerts | q "(array_values(array_filter(\$d, function(\$a){ return \$a['kind']==='$1' && substr(\$a['install_path'], -strlen('$2'))==='$2'; }))[0]['id'] ?? 0)"; }
rows()       { sql -e "SELECT ID,user_login,user_pass,user_email,user_activation_key FROM $1.wp_users ORDER BY ID; SELECT umeta_id,user_id,meta_key,meta_value FROM $1.wp_usermeta ORDER BY umeta_id; SELECT option_id,option_value FROM $1.wp_options WHERE option_name='active_plugins'"; }

echo "== waiting for $DBIMG"
for _ in $(seq 1 60); do sql -e 'SELECT 1' >/dev/null && break; sleep 2; done

echo "== installing WordPress"
docker exec -w /home "$WPC" sh -c 'wp --allow-root --quiet core download --path=/home/_core >/dev/null 2>&1'
mk() {  # mk <account> <site> <admin> [dbuser dbpass]
  local acct="$1" site="$2" admin="$3" u="${4:-root}" p="${5:-rootpw}"
  docker exec "$WPC" sh -c "mkdir -p /home/$acct && cp -r /home/_core /home/$acct/$site"
  wp config create --path="/home/$acct/$site" --dbname="wp_$site" --dbuser="$u" --dbpass="$p" --dbhost=db --skip-check >/dev/null
  sql -e "CREATE DATABASE IF NOT EXISTS wp_$site"
  wp core install --path="/home/$acct/$site" --url="http://$site.test" --title="$site" --admin_user="$admin" \
     --admin_password="Owner-$site-pw" --admin_email="$admin@$site.example" --skip-email >/dev/null
  docker exec "$AWC" sh -c "echo /home/$acct/$site >> /work/roots.txt"
}
docker exec "$AWC" sh -c ': > /work/roots.txt'
mk acct1 s1 owner1
mk acct2 s2 boss2; mk acct3 s3 boss3; mk acct4 s4 boss4
mk acct5 s5 gina;  mk acct5 s5stg gina
mk acct6 s6 sam
mk acct7 s7 olly
mk acct8 s8 quinn
mk acct9 s9 owner9
mk acct10 s10 nora

# Staging copy: same login, email AND hash in one account (s5 -> s5stg).
h5="$(sql -e "SELECT user_pass FROM wp_s5.wp_users WHERE ID=1")"
sql -e "UPDATE wp_s5stg.wp_users SET user_pass='$h5', user_email='gina@s5.example' WHERE ID=1"
sql -e "UPDATE wp_s5.wp_users SET user_email='gina@s5.example' WHERE ID=1"
# Usual login addresses, recorded at the first check.
weval /home/acct9/s9 '$_SERVER["REMOTE_ADDR"]="198.51.100.7"; WP_Session_Tokens::get_instance(1)->create(time()+86400);'
weval /home/acct10/s10 '$_SERVER["REMOTE_ADDR"]="203.0.113.50"; WP_Session_Tokens::get_instance(1)->create(time()+86400);'

echo "== baseline"
r="$(aw round)"; echo "   $r"
is 0 "$(alerts | q "count(array_filter(\$d, function(\$a){ return in_array(\$a['kind'], ['password_changed','email_changed','new_admin','gained_rights']); }))")" \
   'first check raises no "changed" alert'

echo "== AC1"
sql -e "UPDATE wp_s1.wp_users SET user_pass=MD5('attacker-pw-1') WHERE ID=1"
aw round >/dev/null; aw round >/dev/null
is critical "$(sev_kind password_md5 /s1)" 'AC1: MD5 written into the database: critical, once over two rounds'
wp user update 1 --path=/home/acct1/s1 --user_pass='Proper-New-Pass-1' >/dev/null
aw round >/dev/null
is medium "$(sev_kind password_changed /s1)" 'AC1: then a proper WordPress hash: medium, once'

echo "== AC2"
sql -e "UPDATE wp_s1.wp_users SET user_pass=MD5('attacker-pw-2') WHERE ID=1"
lg="$(weval /home/acct1/s1 '$_SERVER["REMOTE_ADDR"]="192.0.2.66"; $u = wp_signon(["user_login"=>"owner1","user_password"=>"attacker-pw-2"]); echo is_wp_error($u) ? "ERR" : "OK";')"
is OK "$lg" 'AC2: the MD5 password logs in through real WordPress (and WordPress rehashes it)'
fmt="$(sql -e "SELECT LEFT(user_pass,4) FROM wp_s1.wp_users WHERE ID=1")"
aw round >/dev/null
is "medium,medium" "$(sev_kind password_changed /s1)" "AC2: the hidden MD5 (now '$fmt...') is still a password change, at least medium"
is 0 "$(alerts | q "(int) (stripos(array_values(array_filter(\$d, function(\$a){ return \$a['kind']==='password_changed' && substr(\$a['install_path'], -3)==='/s1'; }))[0]['what'], 'md5') !== false)")" \
   'AC2: the text does not claim an MD5 was seen'

echo "== AC3"
h2="$(sql -e "SELECT user_pass FROM wp_s2.wp_users WHERE ID=1")"
sql -e "UPDATE wp_s3.wp_users SET user_pass='$h2' WHERE ID=1; UPDATE wp_s4.wp_users SET user_pass='$h2' WHERE ID=1"
aw round >/dev/null
is critical "$(sev_kind shared_hash /s2)" 'AC3: the same hash on 3 sites in 3 accounts: critical'
is 3 "$(alerts | q "count(array_values(array_filter(\$d, function(\$a){ return \$a['kind']==='shared_hash' && substr(\$a['install_path'], -strlen('/s2'))==='/s2'; }))[0]['targets'])")" \
   'AC3: one alert naming 3'
is high "$(sev_kind shared_hash /s5)" 'AC3: a staging copy in the same account: high'

echo "== AC4"
n6="$(alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s6'))==='/s6'; }))")"
wp user update 1 --path=/home/acct6/s6 --display_name='Sam S.' --first_name=Sam >/dev/null
aw round >/dev/null
is "$n6" "$(alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s6'))==='/s6'; }))")" 'AC4: a profile edit without these changes: no alert'
wp user update 1 --path=/home/acct6/s6 --user_email='sam.new@elsewhere.example' >/dev/null
wp user create helper helper@s6.example --role=administrator --path=/home/acct6/s6 >/dev/null
wp user create ed ed@s6.example --role=editor --path=/home/acct6/s6 >/dev/null
aw round >/dev/null
wp user set-role ed administrator --path=/home/acct6/s6 >/dev/null
aw round >/dev/null
is high "$(sev_kind email_changed /s6)" 'AC4: email change: high'
is high "$(sev_kind new_admin /s6)"     'AC4: new administrator: high'
is high "$(sev_kind gained_rights /s6)" 'AC4: rights given: high'
# A normal login that upgrades the format: a phpass hash, then a real login.
php_hash="$(weval /home/acct6/s6 'require_once ABSPATH . WPINC . "/class-phpass.php"; echo (new PasswordHash(8, true))->HashPassword("Sam-Old-Pw");')"
sql -e "UPDATE wp_s6.wp_users SET user_pass='$php_hash' WHERE user_login='helper'"
aw round >/dev/null      # (that SQL write is itself a medium change; not what is tested here)
above6() { alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s6'))==='/s6' && \$a['severity']!=='info'; }))"; }
before6="$(above6)"
lg6="$(weval /home/acct6/s6 '$_SERVER["REMOTE_ADDR"]="203.0.113.77"; $u = wp_signon(["user_login"=>"helper","user_password"=>"Sam-Old-Pw"]); echo is_wp_error($u) ? "ERR" : substr(get_userdata($u->ID)->user_pass, 0, 4);')"
aw round >/dev/null
is "$before6" "$(above6)" "AC4: a normal login that upgrades the format (now '$lg6...'): no alert above information"
is 1 "$(count_kind format_upgraded /s6)" 'AC4: it is recorded as information'

echo "== AC5"
aw age-baseline 8 >/dev/null
weval /home/acct9/s9 '$_SERVER["REMOTE_ADDR"]="198.51.100.7"; WP_Session_Tokens::get_instance(1)->create(time()+86400);'
weval /home/acct10/s10 '$_SERVER["REMOTE_ADDR"]="203.0.113.50"; WP_Session_Tokens::get_instance(1)->create(time()+86400);'
aw round >/dev/null
n9="$(alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s9'))==='/s9' && \$a['severity']!=='info'; }))")"
sql -e "UPDATE wp_s9.wp_users SET user_pass=MD5('attacker-pw-9') WHERE ID=1"                         # 1. database write
aw round >/dev/null
s1n="$(alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s9'))==='/s9' && \$a['severity']!=='info'; }))")"
is $((n9+1)) "$s1n" 'AC5 step 1: the database write is alerted'
weval /home/acct9/s9 '$_SERVER["REMOTE_ADDR"]="192.0.2.99"; wp_signon(["user_login"=>"owner9","user_password"=>"attacker-pw-9"]);' >/dev/null   # 2. login
aw round >/dev/null
is "$s1n" "$(alerts | q "count(array_filter(\$d, function(\$a){ return substr(\$a['install_path'], -strlen('/s9'))==='/s9' && \$a['severity']!=='info'; }))")" \
   'AC5 step 2: the login alone adds nothing above information'
if wp plugin install wp-file-manager --activate --path=/home/acct9/s9 >/dev/null 2>&1; then           # 3. file manager
  aw round >/dev/null
  is critical "$(sev_kind file_manager /s9)" 'AC5 step 3: the file manager after the new-address login: critical'
  docker exec "$WPC" sh -c 'echo "<?php echo 1;" > /home/acct9/s9/wp-content/uploads/panel.php'          # 4. upload
  aw round >/dev/null
  is 1 "$(count_kind file_manager /s9)" 'AC5: alerts after step 1 and step 3, and no more'
  # Owner, usual address, same plugin.
  docker exec "$WPC" sh -c 'cp -r /home/acct9/s9/wp-content/plugins/wp-file-manager /home/acct10/s10/wp-content/plugins/'
  weval /home/acct10/s10 '$_SERVER["REMOTE_ADDR"]="203.0.113.50"; WP_Session_Tokens::get_instance(1)->create(time()+86400);'
  wp plugin activate wp-file-manager --path=/home/acct10/s10 >/dev/null
  aw round >/dev/null
  is info "$(sev_kind file_manager /s10)" 'AC5: owner installing it from a usual address: information only'
  # Renamed folder.
  docker exec "$WPC" sh -c 'cp -r /home/acct9/s9/wp-content/plugins/wp-file-manager /home/acct8/s8/wp-content/plugins/site-tools'
  aw round >/dev/null
  is 1 "$(count_kind file_manager /s8)" 'AC5: a renamed plugin folder is still recognised'
  is 1 "$(docker exec "$WPC" sh -c 'test -f /home/acct9/s9/wp-content/plugins/wp-file-manager/file_folder_manager.php && echo 1')" \
     'the genuine plugin is not moved'
else
  bad 'AC5 step 3: could not download wp-file-manager from wordpress.org (no network?) -- not verified'
fi

echo "== AC6"
mdid="$(id_kind password_md5 /s9)"
tok="$(weval /home/acct9/s9 '$_SERVER["REMOTE_ADDR"]="192.0.2.99"; echo WP_Session_Tokens::get_instance(1)->create(time()+86400);')"
app="$(weval /home/acct9/s9 '[$p] = WP_Application_Passwords::create_new_application_password(1, ["name" => "x"]); echo $p;')"
rkey="$(weval /home/acct9/s9 'echo get_password_reset_key(get_userdata(1));')"
sql -e "UPDATE wp_s9.wp_users SET user_email='evil@attacker.example' WHERE ID=1"
aw round >/dev/null
mdid="$(id_kind email_and_password /s9)"; [[ "$mdid" != "0" ]] || mdid="$(id_kind password_md5 /s9)"
check_all() {
  weval /home/acct9/s9 '
    add_filter("application_password_is_api_request", "__return_true");
    add_filter("wp_is_application_passwords_available", "__return_true");
    add_filter("wp_is_application_passwords_available_for_user", "__return_true");
    $r = [];
    $r[] = is_wp_error(wp_authenticate("owner9", "attacker-pw-9")) ? "pw:no" : "pw:yes";
    $r[] = WP_Session_Tokens::get_instance(1)->verify("'"$tok"'") ? "sess:yes" : "sess:no";
    $u = wp_authenticate_application_password(null, "owner9", "'"$app"'");
    $r[] = ($u instanceof WP_User) ? "app:yes" : "app:no";
    $r[] = is_wp_error(check_password_reset_key("'"$rkey"'", "owner9")) ? "reset:no" : "reset:yes";
    $r[] = user_can(1, "manage_options") ? "admin:yes" : "admin:no";
    echo implode(" ", $r);'
}
is "pw:yes sess:yes app:yes reset:yes admin:yes" "$(check_all)" 'AC6: before: password, session, application password and reset link all work'
b9="$(rows wp_s9)"
lk="$(aw lock "$mdid")"
lid="$(echo "$lk" | q '$d["sites"][0]["lockout_id"] ?? 0')"
is "pw:no sess:no app:no reset:no admin:no" "$(check_all)" 'AC6: after: password, session, application password and reset link all fail'
is "owner9@s9.example" "$(sql -e "SELECT user_email FROM wp_s9.wp_users WHERE ID=1")" 'the last known email is restored'
is "" "$(sql -e "SELECT option_value FROM wp_s9.wp_options WHERE option_name='active_plugins'" | grep -o wp-file-manager || true)" 'the file manager from the alert is deactivated'
page="$(docker exec -w /home/acct9/s9 "$WPC" php -r '$_SERVER["HTTP_HOST"]="s9.test"; $_SERVER["REQUEST_URI"]="/"; $_SERVER["SERVER_PROTOCOL"]="HTTP/1.1"; $_SERVER["REQUEST_METHOD"]="GET"; define("WP_USE_THEMES", true); require "wp-blog-header.php";' 2>/dev/null | grep -c '</html>' || true)"
is 1 "$page" "AC6: the site's pages still work"
aw undo "$lid" >/dev/null
a9="$(rows wp_s9)"
strip() { grep -v -E 'session_tokens' | sed -E 's/^(1\towner9\t)[^\t]*/\1PASS/'; }
is "$(echo "$b9" | strip)" "$(echo "$a9" | strip)" 'AC6: undo gives identical rows except sessions and the attacker'"'"'s password'
lk2="$(aw lock "$mdid")"; lid2="$(echo "$lk2" | q '$d["sites"][0]["lockout_id"] ?? 0')"
gb="$(aw giveback "$lid2")"
key="$(echo "$gb" | q 'preg_replace("/.*key=([^&]+).*/", "$1", $d["reset_link"])')"
is "ok" "$(weval /home/acct9/s9 'echo is_wp_error(check_password_reset_key("'"$key"'", "owner9")) ? "bad" : "ok";')" '"Give access back": the fresh reset link works in WordPress'
is "admin:yes" "$(weval /home/acct9/s9 'echo user_can(1, "manage_options") ? "admin:yes" : "admin:no";')" '"Give access back": rights restored'

echo "== AC7"
# Only administrator.
pv="$(aw lock-user /home/acct7/s7 1 rights | q '$d["preview"]["accounts"][0]["warnings"][0] ?? ""')"
[[ "$pv" == *"only administrator"* ]] && ok 'AC7: the only administrator is said before confirming' || bad "AC7: only-administrator warning missing ($pv)"
sql -e "UPDATE wp_s7.wp_usermeta SET meta_value='a:1:{s:13:\"administrator\";b:1;}' WHERE user_id=1 AND meta_key='wp_capabilities'"
sql -e "UPDATE wp_s7.wp_usermeta SET meta_value='10' WHERE user_id=1 AND meta_key='wp_user_level'"
# Backup failure.
c7="$(sql -e 'CHECKSUM TABLE wp_s7.wp_users, wp_s7.wp_usermeta, wp_s7.wp_options')"
docker exec "$AWC" sh -c 'mv /work/database/admin-watch/backups /work/bk.moved && echo x > /work/database/admin-watch/backups'
r7="$(aw lock-user /home/acct7/s7 1 | q '$d["result"]["sites"][0]["message"]')"
is "$c7" "$(sql -e 'CHECKSUM TABLE wp_s7.wp_users, wp_s7.wp_usermeta, wp_s7.wp_options')" "AC7: backup failure: no row changed ($r7)"
docker exec "$AWC" sh -c 'rm /work/database/admin-watch/backups && mv /work/bk.moved /work/database/admin-watch/backups'
# Database failure midway: a database user that may update wp_users but not wp_usermeta.
sql -e "CREATE USER 'u7'@'%' IDENTIFIED BY 'u7pw'; GRANT SELECT ON wp_s7.* TO 'u7'@'%'; GRANT UPDATE ON wp_s7.wp_users TO 'u7'@'%'; GRANT UPDATE ON wp_s7.wp_options TO 'u7'@'%'; FLUSH PRIVILEGES"
docker exec "$WPC" sh -c "sed -i \"s/define( 'DB_USER', 'root' )/define( 'DB_USER', 'u7' )/; s/define( 'DB_PASSWORD', 'rootpw' )/define( 'DB_PASSWORD', 'u7pw' )/\" /home/acct7/s7/wp-config.php"
r7="$(aw lock-user /home/acct7/s7 1 | q '$d["result"]["sites"][0]["message"]')"
is "$c7" "$(sql -e 'CHECKSUM TABLE wp_s7.wp_users, wp_s7.wp_usermeta, wp_s7.wp_options')" "AC7: database failure midway: rolled back ($r7)"
# Redis-style object cache, and a reversal by a script after 30 seconds.
docker exec "$WPC" sh -c 'echo "<?php // object cache" > /home/acct8/s8/wp-content/object-cache.php'
r8="$(aw lock-user /home/acct8/s8 1 rights,sessions,password | q '$d["result"]["sites"][0]["message"]')"
[[ "$r8" == *"sessions may stay active until the cache is cleared"* && "$r8" != *"Locked out"* ]] \
  && ok 'AC7: object cache: says sessions may stay active, never "locked out"' || bad "AC7: object cache message: $r8"
( sleep 30; sql -e "UPDATE wp_s8.wp_usermeta SET meta_value='a:1:{s:13:\"administrator\";b:1;}' WHERE user_id=1 AND meta_key='wp_capabilities'" ) &
wait $!
AW_SKEW=61 aw recheck >/dev/null
is critical "$(sev_kind lockout_reversed /s8)" 'AC7: reversed by a script after 30 seconds: critical at the 1-minute check'
AW_SKEW=601 aw recheck >/dev/null
is 1 "$(count_kind lockout_reversed /s8)" 'AC7: no loop'

echo "== AC8"
docker exec "$DBC" sh -c 'true'
{
  sql -e "SELECT user_pass FROM wp_s1.wp_users UNION SELECT user_pass FROM wp_s2.wp_users UNION SELECT user_pass FROM wp_s6.wp_users UNION SELECT user_pass FROM wp_s9.wp_users UNION SELECT user_pass FROM wp_s8.wp_users"
  sql -e "SELECT meta_value FROM wp_s9.wp_usermeta WHERE meta_key='session_tokens'" | grep -o -E '"[0-9a-f]{64}"' | tr -d '"' || true
  printf '%s\n%s\n%s\n%s\n%s\n' "$tok" "$app" "$rkey" "$key" "attacker-pw"
} | docker exec -i "$AWC" sh -c 'cat > /tmp/secrets'
aw alerts > /dev/null
leaks="$(docker exec "$AWC" sh -c 'grep -v "^$" /tmp/secrets > /tmp/s2; aw_out=$(php /src/docker/admin-watch/drive.php alerts; php /src/docker/admin-watch/drive.php status); { cat /work/database/serverscrub.db* /work/logs/* 2>/dev/null; echo "$aw_out"; } | grep -a -c -F -f /tmp/s2 || true')"
is 0 "$leaks" 'AC8: no hash, password, session value or reset key in the product database, logs, alerts or panel data'

echo "== AC9: 200 sites, 10 unreachable"
for t in $(sql -e "SHOW TABLES FROM wp_s2"); do echo "$t"; done > /dev/null
docker exec -i "$DBC" sh -c 'cat > /tmp/clone.sql' <<'SQL'
-- MySQL 8 is strict: wp_users' '0000-00-00' default fails CREATE TABLE LIKE.
SET SESSION sql_mode = '';
DELIMITER //
CREATE PROCEDURE clone_all()
BEGIN
  DECLARE i INT DEFAULT 1;
  WHILE i <= 190 DO
    SET @db = CONCAT('wp_bulk', i);
    SET @s = CONCAT('CREATE DATABASE ', @db); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('CREATE TABLE ', @db, '.wp_users LIKE wp_s2.wp_users'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('CREATE TABLE ', @db, '.wp_usermeta LIKE wp_s2.wp_usermeta'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('CREATE TABLE ', @db, '.wp_options LIKE wp_s2.wp_options'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('INSERT INTO ', @db, '.wp_users SELECT * FROM wp_s2.wp_users'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('UPDATE ', @db, '.wp_users SET user_pass = CONCAT(user_pass, ', i, ')'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('INSERT INTO ', @db, '.wp_usermeta SELECT * FROM wp_s2.wp_usermeta'); PREPARE x FROM @s; EXECUTE x;
    SET @s = CONCAT('INSERT INTO ', @db, '.wp_options SELECT * FROM wp_s2.wp_options'); PREPARE x FROM @s; EXECUTE x;
    SET i = i + 1;
  END WHILE;
END//
DELIMITER ;
SQL
docker exec "$DBC" sh -c 'B=$(command -v mariadb || command -v mysql); $B -uroot -prootpw mysql < /tmp/clone.sql && $B -uroot -prootpw mysql -e "CALL clone_all()"'
docker exec "$AWC" sh -c '
  : > /work/bulk.txt
  for i in $(seq 1 200); do
    d=/home/bulk$i/site; mkdir -p $d/wp-content/plugins
    if [ $i -le 190 ]; then db=wp_bulk$i; host=db; pw=rootpw
    elif [ $i -le 195 ]; then db=wp_bulk1; host=db; pw=wrong-password
    else db=wp_bulk1; host=10.255.255.1; pw=rootpw; fi
    printf "<?php\ndefine(\x27DB_NAME\x27, \x27%s\x27);\ndefine(\x27DB_USER\x27, \x27root\x27);\ndefine(\x27DB_PASSWORD\x27, \x27%s\x27);\ndefine(\x27DB_HOST\x27, \x27%s\x27);\n\$table_prefix = \x27wp_\x27;\n" $db $pw $host > $d/wp-config.php
    echo $d >> /work/bulk.txt
  done'
sql -e "FLUSH STATUS" >/dev/null
c0="$(sql -e "SHOW GLOBAL STATUS LIKE 'Connections'" | awk '{print $2}')"
r9="$(aw round /work/bulk.txt)"
echo "   $r9"
c1="$(sql -e "SHOW GLOBAL STATUS LIKE 'Connections'" | awk '{print $2}')"
mx="$(sql -e "SHOW GLOBAL STATUS LIKE 'Max_used_connections'" | awk '{print $2}')"
secs="$(echo "$r9" | q '$d["seconds"]')"
echo "   connections opened: $((c1-c0)), max at once (server-wide, incl. this shell): $mx, load: $(docker exec "$AWC" cat /proc/loadavg)"
is 190 "$(echo "$r9" | q '$d["checked"]')" 'AC9: the 190 reachable sites are read'
is 10 "$(echo "$r9" | q '$d["unchecked"]')" 'AC9: the 10 unreachable ones are "not checked"'
[[ "$(echo "$r9" | q '$d["seconds"] <= 300 ? 1 : 0')" == 1 ]] && ok "AC9: the round took ${secs}s (limit 300)" || bad "AC9: the round took ${secs}s (limit 300)"
[[ "$mx" -le 3 ]] && ok "AC9: at most one connection from the watch at a time (server max used: $mx)" || bad "AC9: max used connections $mx"

echo
echo "== $PASS passed, $FAIL failed (PHP $PHPV, $DBIMG)"
[[ $FAIL -eq 0 ]]
