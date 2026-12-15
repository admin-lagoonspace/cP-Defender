<?php
/**
 * SERV-83. The oldest flat pattern, base64_decode_exec, matches a decode and an
 * eval() on one line. That is how encoded modules of billing systems are sold,
 * and a scan without ClamAV quarantined them, on the one site of a hosting
 * server that takes the money. The pattern reports now. Whatever else says
 * "malware" about such a file still moves it.
 *
 * test_serv83_encoded_modules.php has the ones that only the flat patterns see.
 *
 * Generated shapes; no licensed code was used. Nothing decodes to anything.
 */
$b = substr(str_repeat('SU5FUlQgVEVTVCBGSVhUVVJF', 20), 0, 400);      // "INERT TEST FIXTURE"
$cut = implode("'.'", str_split(str_repeat($b, 40), 90));
$m = 'clients/modules/';

return [
    ['an encoded module, decoded and run on one line', $m . 'servers/zq/zq.php',
     "<?php\nif (!defined('WHMCS')) die('x');\n\$e = '$cut'; \$d = gzinflate(base64_decode(\$e)); eval(\$d);\n", 'left', 'eval_decoded_payload'],
    ['an encoded gateway callback that reads the payment', $m . 'gateways/callback/zq.php',
     "<?php\nrequire '../../../init.php';\n\$id = (int) \$_POST['invoiceid'];\n\$d = str_rot13(base64_decode('$cut')); eval(\$d);\n", 'left', 'eval_decoded_payload'],
    // Something else in the file says malware: that decides.
    ['the same scrambled with goto', $m . 'addons/zq/g.php',
     '<?php goto Xa1b2; Xa1b2: $u = "http://x.invalid/a"; goto Qz9; Qz9: $k = base64_decode("' . substr($b, 0, 80) . '"); eval(zq_open($k));', 'moved', 'goto_flattened_dropper'],
];
