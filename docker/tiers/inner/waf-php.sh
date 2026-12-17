#!/usr/bin/env bash
# inner helper: WAFInstaller::status() / ::install() as JSON from an installed product.
#   waf-php.sh status|install
D=/usr/local/serverscrub
cd "$D" && php -r 'define("SG_API", 1); require "backend/config/mode.php";
  foreach (glob("backend/lib/*.php") as $f) { require_once $f; }
  echo json_encode($argv[1] === "install" ? WAFInstaller::install() : WAFInstaller::status()), "\n";' "$1" 2>/dev/null | tail -1
