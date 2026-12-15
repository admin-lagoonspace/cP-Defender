<?php
/**
 * Every rule of one build over every file that ships, for test_own_files.php.
 * A process of its own, because two builds have the same class names.
 *
 *   php own_files.php <folder holding backend/> <json: list of [name, file]>
 *
 * Prints "<rule> <file>" per match. php_in_uploads is left out: it says where a
 * file is, not what is in it.
 */
define('SG_ROOT', sys_get_temp_dir());
require $argv[1] . '/backend/lib/Heuristics.php';
require_once $argv[1] . '/backend/lib/Signatures.php';
$fast = method_exists('PhpFlow', 'fast');
$hits = [];
foreach (json_decode(file_get_contents($argv[2]), true) as [$name, $file]) {
    $c = (string) file_get_contents($file);
    foreach (['/home/a/pkg/serverscrub/', '/home/a/public_html/serverscrub/', '/usr/local/serverscrub/'] as $at) {
        foreach ([true, false] as $clam) {
            $h = Heuristics::evaluate($at . $name, $c, $clam);
            foreach ($h === null ? [] : array_merge([$h['name']], $h['also'] ?? []) as $n) { $hits["$n $name"] = true; }
        }
    }
    foreach (Signatures::BUILTIN as $n => $re) {
        if (@preg_match($fast ? PhpFlow::fast($re, $c) : $re, $c)) { $hits["$n $name"] = true; }
    }
}
echo implode("\n", array_keys($hits)), "\n-- done\n";
