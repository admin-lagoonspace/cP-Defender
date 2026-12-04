<?php
// Shakaal probe: a prerender.io-style dynamic-rendering middleware (legitimate) vs seo_cloaking.
$ctx = require __DIR__ . '/../bootstrap.php';
$c = '<?php
$bots = array("googlebot", "bingbot", "yandex", "baiduspider", "facebookexternalhit", "twitterbot");
$ua = strtolower($_SERVER["HTTP_USER_AGENT"] ?? "");
foreach ($bots as $b) { if (strpos($ua, $b) !== false) {
  $ch = curl_init("https://service.prerender.io/https://" . $_SERVER["HTTP_HOST"] . $_SERVER["REQUEST_URI"]);
  curl_setopt($ch, CURLOPT_HTTPHEADER, array("X-Prerender-Token: " . getenv("PRERENDER_TOKEN")));
  curl_setopt($ch, CURLOPT_RETURNTRANSFER, true); echo curl_exec($ch); exit; } }
';
$h = Heuristics::evaluate('/home/u/public_html/prerender.php', $c);
echo 'prerender middleware: ' . ($h ? "$h[name]/$h[severity]" : 'clean') . "\n";
echo 'days in quarantine for high: ' . Scanner::policyDaysFor('high') . "\n";
