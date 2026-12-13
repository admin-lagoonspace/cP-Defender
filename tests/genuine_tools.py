# Genuine tools that look like the two rules which quarantine, and the few that
# must still be taken (SERV-68, SERV-69). Run by tests/test_genuine_tools.php,
# in docker, at test time: nothing here is stored as a file, and nothing in it
# works. usage: genuine_tools.py <repo> <dir>
#
# 8cd30c8 moved 24 of these 58 genuine shapes. A random $u['pass'] made the fixed
# $u['login'] beside it "random", and any packed line, any eval and any
# $_REQUEST in one file made a packed shell, which is what an encoded billing
# module looks like. The wanted answer is 'act', 'report' or None.
import base64
import importlib.util
import json
import os
import random
import sys
import tempfile
import time

os.environ['SG_ROOT'] = tempfile.mkdtemp()
spec = importlib.util.spec_from_file_location('m', sys.argv[1] + '/backend/daemon/monitor.py')
mon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mon)
OUT, INDEX = sys.argv[2], []
random.seed(1)


def add(rule, want, label, path, body):
    data = body if isinstance(body, bytes) else body.encode('latin-1')
    fn = os.path.join(OUT, '%d.txt' % len(INDEX))
    with open(fn, 'wb') as f:
        f.write(data)
    t = time.time()
    got = (mon.sql_admin_creator if rule == 'sqla' else mon.packed_code)(path, data, data.lower())
    INDEX.append([rule, want, label, path, fn, got, time.time() - t])


# -- sql_admin_creator ---------------------------------------------------------
def a(want, label, body, path='public_html/recover.php'):
    add('sqla', want, label, '/home/a/' + path, "<?php\n" + body)


cfg=r'''
  $c = file_get_contents($f);
  preg_match("/DB_NAME'\s*,\s*'([^']+)/", $c, $n); preg_match("/DB_PASSWORD'\s*,\s*'([^']*)/", $c, $w);
  preg_match('/\$table_prefix\s*=\s*\'([^\']+)/', $c, $p); $p = $p[1];
  $db = new mysqli('db.invalid','u',$w[1],$n[1]);
'''
hunt="foreach (glob(__DIR__.'/*/wp-config.php') as $f) {\n"
meta=r'''  $id=$db->insert_id; $db->query("INSERT INTO `{$p}usermeta` (user_id,meta_key,meta_value) VALUES ($id,'{$p}capabilities','a:1:{s:13:\"administrator\";b:1;}')");
'''
def ins(l,h): return '  $db->query("INSERT INTO `{$p}users` (user_login,user_pass,user_email) VALUES (\'%s\',\'%s\',\'a@x.invalid\')");\n'%(l,h)
a('report', 'fixed login, $user[pass] assigned by key',hunt+cfg+"  $user=array(); $user['login']='support'; $user['pass']=bin2hex(random_bytes(8)); $h=md5($user['pass']);\n"+ins("{$user['login']}","$h")+meta+"}")
a('report', 'fixed login, $admin[password] key, concat',hunt+cfg+"  $admin['user']='recovery'; $admin['password']=substr(md5(uniqid()),0,12); $h=md5($admin['password']);\n"+'  $db->query("INSERT INTO ".$p."users (user_login,user_pass) VALUES (\'".$admin["user"]."\',\'".$h."\')");\n'+meta+"}")
a('report', 'object props this->login / this->pass',"class R{ private $login='support'; private $pass; function run(){ $this->pass=bin2hex(random_bytes(6));\n"+hunt+cfg+"$h=md5($this->pass);\n"+ins("{$this->login}","$h")+meta+"}}} (new R)->run();")
a('report', 'object $user->pass random, $user->login fixed',hunt+cfg+"  $user=new stdClass; $user->login='support'; $user->pass=bin2hex(random_bytes(8)); $h=md5($user->pass);\n"+ins("{$user->login}","$h")+meta+"}")
a('report', 'ini of defaults + random salt in shared $cfg',hunt+cfg+"  $cfg=array('login'=>'support','email'=>'a@x'); $cfg['salt']=md5(mt_rand());\n"+ins("{$cfg['login']}","x")+meta+"}")
a('report', 'random function param named like login: addUser(db,login,pass)',"function addUser($db,$p,$login,$pass){\n$h=md5($pass);\n"+ins("$login","$h")+meta+"}\n"+hunt+cfg+"  $pass=bin2hex(random_bytes(6)); addUser($db,$p,'support',$pass);}")
a('report', 'helper esc($v) called with random pass and login',"function esc($db,$v){ return $db->real_escape_string($v);}\n"+hunt+cfg+"  $pass=bin2hex(random_bytes(6)); $h=esc($db,md5($pass)); $l=esc($db,'support');\n"+ins("$l","$h")+meta+"}")
a('report', 'helper q($v) quoting used inline',"function q($v){ $x=addslashes($v); return \"'\".$x.\"'\";}\n"+hunt+cfg+"  $pass=bin2hex(random_bytes(6));\n  $db->query('INSERT INTO '.$p.'users (user_login,user_pass) VALUES ('.q('support').','.q(md5($pass)).')');\n"+meta+"}")
a('report', 'helper esc with $x static var reuse',"function esc($v){ $o=$v; return $o;}\n"+hunt+cfg+"  $o='support'; $pass=esc(uniqid()); $h=md5($pass);\n"+ins("$o","$h")+meta+"}")
a('report', 'loop over admins list w/ random pass: foreach($admins as $a)',hunt+cfg+"  $admins=array(array('login'=>'agency','email'=>'a@x'),array('login'=>'client','email'=>'b@x'));\n foreach($admins as $u){ $u['pass']=bin2hex(random_bytes(8)); $h=md5($u['pass']);\n"+ins("{$u['login']}","$h")+meta+"}}")
a('report', 'migrated user rows; random new pass per row ($row)',hunt+cfg+"  $res=$db->query('SELECT * FROM old_users'); while($row=$res->fetch_assoc()){ $row['user_pass']=md5(mt_rand());\n"+ins("{$row['user_login']}","{$row['user_pass']}")+meta+"}}")
a('report', 'JSON/CSV users with random pass',hunt+cfg+"  $rows=json_decode(file_get_contents('users.json'),true); foreach($rows as $r){ $r['pass']=substr(str_shuffle('abcdefghijkl'),0,10); $h=md5($r['pass']);\n"+ins("{$r['login']}","$h")+meta+"}}")
a('report', 'login derived from site domain + pass random',hunt+cfg+"  $login='admin_'.basename(dirname($f)); $pass=bin2hex(random_bytes(6)); $h=md5($pass);\n"+ins("$login","$h")+meta+"}")
a('report', 'sprintf %s fixed login random pass',hunt+cfg+"  $pass=bin2hex(random_bytes(6));\n  $db->query(sprintf(\"INSERT INTO %susers (user_login,user_pass,user_email) VALUES ('%s','%s','a')\",$p,'support',md5($pass)));\n"+meta+"}")
a('report', 'sprintf numbered args',hunt+cfg+"  $pass=bin2hex(random_bytes(6));\n  $db->query(sprintf('INSERT INTO %1$susers (user_login,user_pass) VALUES (\"%2$s\",\"%3$s\")',$p,'support',md5($pass)));\n"+meta+"}")
a('report', 'prepared bind fixed login',hunt+cfg+"  $pass=md5(uniqid()); $login='support'; $s=$db->prepare(\"INSERT INTO {$p}users (user_login,user_pass) VALUES (?,?)\"); $s->bind_param('ss',$login,$pass); $s->execute();\n"+meta+"}")
a('report', 'prepared execute array(named)',hunt+cfg+"  $pass=md5(uniqid()); $s=$db->prepare(\"INSERT INTO {$p}users (user_login,user_pass) VALUES (:login,:pass)\"); $s->execute(array(':login'=>'support',':pass'=>$pass));\n"+meta+"}")
a(None, 'generic insert($table,$data) helper, fixed login',"function insert($db,$t,$data){ $k=implode(',',array_keys($data)); $v=implode(\"','\",$data); $db->query(\"INSERT INTO $t ($k) VALUES ('$v')\"); }\n"+hunt+cfg+"  insert($db,$p.'users',array('user_login'=>'support','user_pass'=>md5(uniqid()),'user_registered'=>date('c')));\n"+meta+"}")
a('report', 'generic helper w/ nested fn value for login',"function insert($db,$t,$data){ $db->query(\"INSERT INTO $t users \"); }\n"+hunt+cfg+"  $pass=uniqid(); insert($db,$p.'users',array('user_login'=>strtolower('Support'),'user_pass'=>md5($pass)));\n"+meta+"}")
a('report', 'ON DUPLICATE / INSERT SET fixed',hunt+cfg+"  $pass=md5(uniqid()); $db->query(\"INSERT INTO {$p}users SET user_login='support', user_pass='$pass'\");\n"+meta+"}")
a('report', 'staging clone: random prefix/db + agency admin',"$stg='stg'.mt_rand(1000,9999); $dst=__DIR__.'/'.$stg; @mkdir($dst);\nforeach(scandir(__DIR__) as $e){ if($e[0]!=='.') @copy($e,\"$dst/$e\"); }\n$f=\"$dst/wp-config.php\";"+cfg+"  $np=$stg.'_'; $login='agency'; $h='x';\n"+ins("$login","$h").replace('{$p}','{$np}')+meta)
a('report', 'staging clone: admin login named after staging id (no input, web-run/cron)',"$stg='stg'.mt_rand(1000,9999); foreach(scandir(__DIR__) as $e){ @copy($e,\"$stg/$e\"); }\n$f=\"$stg/wp-config.php\";"+cfg+"  $login=$stg.'_admin'; $h='x';\n"+ins("$login","$h")+meta)
a(None, 'installer LIBRARY (class, no input here): clone w/ generated login',"class WpCloner{ public function __construct($src,$dst){} function cloneAdmin($f){ foreach(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($this->src)) as $x){ }\n"+cfg+" $login='admin_'.substr(md5(uniqid()),0,6); $h='x';\n"+ins("$login","$h")+meta+" return $login; }}",'app/Services/WpCloner.php')
a('report', 'SSO magic-admin helper library as in host toolkits, no input',"function tk_login($dir){ foreach(glob($dir.'/wp-config.php') as $f){\n"+cfg+" $login='temp_'.mt_rand(); $h='x';\n"+ins("$login","$h")+meta+" } return $login; }",'toolkit/lib/temp_admin.php')
a('report', 'cron staging tool, argv-free, plain random login (bin/)',"#cron\n"+hunt+cfg+" $login='qa'.rand(1,9); $h='x';\n"+ins("$login","$h")+meta+"}",'bin/nightly-qa.php')
a('report', 'unit test seeder, sqlite+wp-config reading','class T extends PHPUnit\\Framework\\TestCase{ function test(){ '+hunt+cfg+" $login='u'.uniqid(); $h='x';\n"+ins("$login","$h")+meta+"}}}",'proj/tests/SeedTest.php')
a(None, 'seeder with Faker in composer pkg',"namespace Acme;\nclass S{ function run($f){ foreach(glob('x') as $q); "+cfg+" $login=$this->faker->userName(); $h='x';\n"+ins("$login","$h")+meta+"}}",'proj/database/seeders/S.php')
a('report', 'recovery with random email only',hunt+cfg+"  $mail='a'.mt_rand().'@x.invalid'; $db->query(\"INSERT INTO {$p}users (user_login,user_email,user_pass) VALUES ('support','$mail','x')\");\n"+meta+"}")
a('report', 'login fixed, but $login reused for temp name earlier',hunt+cfg+"  $i=rand(); $login='support'; $h=md5($i);\n"+ins("$login","$h")+meta+"}")
a('report', 'login from existing author: SELECT ... ORDER BY RAND()',hunt+cfg+"  $r=$db->query(\"SELECT user_login FROM old ORDER BY RAND() LIMIT 1\")->fetch_assoc(); $login=$r['user_login']; $h='x';\n"+ins("$login","$h")+meta+"}")
a('report', 'timing: $start=microtime(true) & list()',hunt+cfg+"  $start=microtime(true); $login='support'; $h='x'; $t=round(microtime(true)-$start,2);\n"+ins("$login","$h")+meta+" echo $t;}")
a('report', '$data array w/ microtime + login',hunt+cfg+"  $data=array(); $data['login']='support'; $data['t0']=microtime(true);\n"+ins("{$data['login']}","x")+meta+"}")
a('report', 'one-statement chain: 1024 char tail crosses no semicolon',hunt+cfg+"  $login = isset($argvx) ? $argvx : 'support'\n  ; $pw=uniqid();\n"+ins("$login","$pw")+meta+"}")
a('report', 'closure gen for pass; same name $gen',"$gen=function($n){ return bin2hex(random_bytes($n)); };\n"+hunt+cfg+"  $login='support'; $pass=$gen(8);\n"+ins("$login","$pass")+meta+"}")
a('report', 'config() helper function containing uniqid elsewhere',"function cfg($k){ static $c; if(!$c) $c=array('login'=>'support','pass'=>uniqid()); return $c[$k]; }\n"+hunt+cfg+"  $login=cfg('login'); $pass=cfg('pass');\n"+ins("$login","$pass")+meta+"}")
a('report', 'credentials() returns pair',"function creds(){ return array('support', bin2hex(random_bytes(6))); }\n"+hunt+cfg+"  list($login,$pass)=creds();\n"+ins("$login","$pass")+meta+"}")
a('report', 'creds[0]',"function creds(){ return array('support', bin2hex(random_bytes(6))); }\n"+hunt+cfg+"  $c2=creds(); \n"+ins("{$c2[0]}","{$c2[1]}")+meta+"}")
a('report', 'users array const + pass appended',hunt+cfg+"  $u=array('support'); $u[]=bin2hex(random_bytes(6));\n"+ins("{$u[0]}","{$u[1]}")+meta+"}")
# must act
n="$first=['a','b'];"
a('act', 'planted base',n+hunt+cfg+"  $login=$first[array_rand($first)].mt_rand(10,99); $h='x';\n"+ins("$login","$h")+meta+"}",'public_html/q.php')

# The same planted code, reached another way.
pick = "$login=$first[array_rand($first)].mt_rand(10,99); $h='x';\n"
put = ins("$login", "$h") + meta
Q = 'public_html/q.php'
a('act', 'planted, in a function that is called', "function go(){ " + n + hunt + cfg + pick + put + "}}\ngo();", Q)
a('act', 'planted, user kept in an array by key', n + hunt + cfg + "$u['login']=$first[mt_rand(0,1)].mt_rand(10,99); $u['pass']='x';\n" + ins("{$u['login']}", "x") + meta + "}", Q)
a('act', 'planted, names from a function that returns a pair', "function mk(){ $k=array('a','b'); return array($k[array_rand($k)].rand(1,9), 'x'); }\n" + hunt + cfg + "list($login,$h)=mk();\n" + put + "}", Q)
a('act', 'planted, skipping a site it cannot read', n + hunt + "if(!is_file($f)) continue;\n" + cfg + "if($db->connect_error) continue;\n" + pick + put + "}", Q)
# The same code where opening the file does not run it, or not for everybody.
a('report', 'a generated login in a function nobody calls', "function go(){ " + n + hunt + cfg + pick + put + "}}", Q)
a('report', 'a generated login in a class', "class G{ function go(){ " + n + hunt + cfg + pick + put + "}}}\n(new G)->go();", Q)
a('report', 'a generated login that needs the request', "if(empty($_GET['go'])) exit;\n" + n + hunt + cfg + pick + put + "}", Q)
a('report', 'a generated login from the command line', "if(PHP_SAPI!=='cli') exit;\n" + n + hunt + cfg + pick + put + "}", Q)
a('report', 'a generated login behind a switch in the file', "$enabled=false;\nif(!$enabled) exit('off');\n" + n + hunt + cfg + pick + put + "}", Q)
a('report', 'a generated login behind a switch around the insert', "$enabled=false;\n" + n + hunt + cfg + pick + "if($enabled){ " + put + "}}", Q)
a('report', 'a generated login after an exit', "exit;\n" + n + hunt + cfg + pick + put + "}", Q)
a('report', 'a list of names used for the password only', n + hunt + cfg + "$u['login']='support'; $u['pass']=$first[array_rand($first)].mt_rand();\n" + ins("{$u['login']}", "{$u['pass']}") + meta + "}", Q)
a('report', 'a list of names used for the e-mail only', n + hunt + cfg + "$login='support'; $mail=$first[array_rand($first)].'@x.invalid'; $h=$mail;\n" + put + "}", Q)
a('report', 'a generated login overwritten before the insert', n + hunt + cfg + pick + "$login='support';\n" + put + "}", Q)
a('report', 'a list of fixed logins, all of them inserted', "$names=array('agency','client');\n" + hunt + cfg + "foreach($names as $login){ $h=md5(mt_rand());\n" + put + "}}", Q)
a('report', 'statements printed for review, not sent', n + hunt + cfg + pick + "echo \"INSERT INTO {$p}users (user_login) VALUES ('$login')\";\n" + meta + "}", Q)


# -- packed_web_shell ----------------------------------------------------------
def a(want, label, path, body):
    add('packed', want, label, '/home/a/public_html/' + path, body)


b=lambda n:base64.b64encode(bytes(random.getrandbits(8) for _ in range(n*3//4))).decode()
raw=lambda n:bytes(random.getrandbits(8) for _ in range(n)).replace(b'\n',b'x').replace(b'?>',b'zz')
ion="<?php //0046a\nif(!extension_loaded('ionCube Loader')){$__oc=strtolower(substr(php_uname(),0,3));$__ln='ioncube_loader_'.$__oc.'_'.substr(phpversion(),0,3).(($__oc=='win')?'.dll':'.so');if(function_exists('dl')){@dl($__ln);}if(function_exists('_il_exec')){return _il_exec();}$__ln='/ioncube/'.$__ln;$__oid=$__id=realpath(ini_get('extension_dir'));$__here=dirname(__FILE__);echo('The file '.__FILE__.' is corrupted.');exit(199);}\n?>\n"
a(None, 'ionCube 400 KB one line','modules/servers/x/x.php',ion+b(400000))
a(None, 'ionCube wrapped at 76','whmcs/includes/functions.php',ion+'\n'.join(b(76) for _ in range(6000)))
a(None, 'ionCube raw binary body','whmcs/includes/api.php',(ion).encode()+raw(400000))
sg="<?php $__v=phpversion();if(!function_exists('sg_load')){$__ixedpath='/ixed/ixed.'.$__v.'.lin';if(function_exists('dl'))@dl($__ixedpath);if(!function_exists('sg_load')){echo 'SourceGuardian loader is required';exit();}}return sg_load('"
a(None, 'SourceGuardian 300 KB','modules/addons/x/lib.php',sg+b(300000)+"');")
lic="function mod_check_license($k){ $r=curl_exec($ch); $d=str_replace(\"\\n\",'',$localkey); $d=base64_decode(strrev($d)); return unserialize($d);} "
out="<?php\nif(!defined('WHMCS')) die('x');\nfunction mod_output($vars){ $action=$_REQUEST['action']; echo $action; }\n"
blob=b(120000)
a('report', 'WHMCS module, request in clear + eval(gzinflate(base64_decode','modules/addons/mod/mod.php',out+"eval(gzinflate(base64_decode('"+blob+"')));\n")
a('report', 'WHMCS module, request in clear + indirect eval (PHP LockIt/generic encoder style)','modules/addons/mod/mod2.php',out+"$_c='"+blob+"'; $_c=gzinflate(base64_decode($_c)); eval($_c);\n")
a('report', 'same, eval("?>".gzuncompress(base64_decode','modules/gateways/pay.php',"<?php\nif($_POST['invoiceid']){ $id=(int)$_POST['invoiceid']; }\neval('?>'.gzuncompress(base64_decode('"+blob+"')));\n")
a('report', 'encoded module with $_SERVER only','modules/addons/mod/mod3.php',"<?php $h=$_SERVER['HTTP_HOST']; $_c='"+blob+"'; eval(gzinflate(base64_decode($_c)));\n")
a('report', 'encoded, licensing cookie name constant','lib/x.php',"<?php define('LIC_COOKIE','x'); $_c='"+blob+"'; eval(gzinflate(base64_decode($_c)));\n")
a('report', 'WHMCS module in WP-free app in theme dir templates','wp-content/mu-plugins/x.php',out+"$_c='"+blob+"'; eval(gzinflate(base64_decode($_c)));\n")
js="/*! lib */var a="+"function(b){return b&&b.c};"*400
a('report', 'single-file DB manager: embedded b64 assets + eval JS + $_GET','tools/dbm.php',"<?php if($_GET['file']=='x.js'){ header('Content-Type: text/javascript'); echo gzinflate(base64_decode('"+blob+"')); exit; } $q=$_POST['query']; ?>\n<script>var r=eval('('+x+')');</script>\n")
a('report', 'single-file manager: PHP console with eval($_POST) (phpMiniAdmin-like admin tools) + assets','tools/console.php',"<?php if($_SESSION['ok']!==1) die; $css=gzuncompress(base64_decode('"+blob+"')); eval($_POST['code']);\n")
a('report', 'template engine compiled app (eval template) with b64 logo','app/all.php',"<?php class T{ function r($t){ eval('?>'.$t); } function c($x){ return gzuncompress($x);} function d($s){ return base64_decode($s);} } $logo='data:image/png;base64,"+blob+"'; $p=$_GET['p'];\n")
a('report', 'assert() in merged framework with b64 asset','app/bundle.php',"<?php function x($a){ assert(is_int($a)); return gzinflate(base64_decode($a)); } $ico='"+blob+"'; $p=$_COOKIE['sid'];\n")
a(None, 'language data file one line','lang/english.php',"<?php $_LANG=unserialize(gzinflate(base64_decode('"+blob+"'))); // eval of _GET\n")
a('report', 'minified CJK lang array (no spaces)','lang/zh.php',("<?php return array("+",".join("'k%d'=>'\u6c34\u706b'"%i for i in range(9000))+"); /* base64_decode gzinflate eval( $_GET */").encode())
a('report', 'wflogs attack data holding an attack body','wp-content/wflogs/attack-data.php',b"<?php exit('Access denied'); __halt_compiler(); ?>\nwfWAF"+raw(60000)+b"POST /x eval(gzinflate(base64_decode($_POST[x]))) "+b(90000).encode())
a('report', 'object cache holding a stored snippet','wp-content/cache/object/a/b.php',"<?php exit; ?>"+'a:2:{s:4:"code";s:40:"eval(gzinflate(base64_decode($_POST[1])))";s:3:"img";s:9:"'+b(90000)+'";}')
a('report', 'SEO/scan log file .php with exit guard, root','logs/waf.php',"<?php exit; ?>\n"+b(60000)+" eval( gzinflate base64_decode $_GET\n")
a(None, 'PHP self-extracting app installer','install.php',"<?php if(isset($_POST['go'])){ $d='"+blob+"'; foreach(unserialize(gzuncompress(base64_decode($d))) as $f=>$c) file_put_contents($f,$c); } ?>\n<script>eval('1')</script>")
a('act', 'shell','q.php',"<?php $z='"+blob+"'; $c=gzinflate(base64_decode($z)); if(isset($_GET['k'])) eval('?>'.$c);\n")

a('act', 'shell, reading its key into a variable first', 'q2.php', "<?php $k=$_POST['k'] ?? ''; $z='" + blob + "'; if($k!==''){ $c=gzuncompress(base64_decode($z)); eval($c); }\n")
a('act', 'shell, unpacking in a function', 'q3.php', "<?php function u($s){ return gzinflate(str_rot13(base64_decode($s))); }\nif(!isset($_COOKIE['k'])) exit; $z='" + blob + "'; eval('?>'.u($z));\n")
a('report', 'module with no guard, request in clear and unrelated packed blob', 'modules/addons/mod/m4.php', "<?php $action=$_REQUEST['action']; $logo=gzinflate(base64_decode('" + blob + "')); if($action==='calc'){ eval('$x='.$f.';'); }\n")
a('report', 'the blob is in another key of the array eval reads', 'app/t.php', "<?php $a['logo']=gzinflate(base64_decode('" + blob + "')); $a['tpl']='x'; if(isset($_GET['p'])) eval('?>'.$a['tpl']);\n")
a('report', 'the variable was replaced before eval', 'app/t2.php', "<?php $c=gzinflate(base64_decode('" + blob + "')); $c='return 1;'; if(isset($_GET['p'])) eval($c);\n")
a('report', 'encoded file whose request is only in a comment', 'app/t3.php', "<?php eval(gzinflate(base64_decode('" + blob + "'))); // if ($_GET['k'])\n")

# -- crafted to be slow ----------------------------------------------------------
# A file author chooses these bytes, and the monitor reads them in its loop. A
# run of spaces after "function" took it 149 seconds.
slow = "<?php $c=file_get_contents('wp-config.php'); $x='DB_NAME usermeta capabilities administrator'; new mysqli(1); glob('*'); $n=['a','b'];\n" \
       + "$db->query(\"INSERT INTO users (user_login) VALUES ('$a')\");"
for label, rest in (('spaces after function', "function" + " " * 120000), ('ends inside an escape', "'\\" * 60000),
                    ('comments never closed', "/*" * 60000), ('heredocs never closed', "<<<A\n" * 64 + "x\n" * 60000),
                    ('nested blocks', "if($a){" * 3900 + "}" * 3900), ('nested closures', "f(function(){" * 3900 + "})" * 3900 + ";")):
    add('sqla', 'report', label, '/home/a/public_html/s.php', slow + rest)

with open(os.path.join(OUT, 'index.json'), 'w') as f:
    json.dump(INDEX, f)
