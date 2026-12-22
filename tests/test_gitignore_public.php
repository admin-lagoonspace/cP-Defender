<?php
/**
 * SERV-181: the public .gitignore of v4.42.1 named 8 internal spec and review
 * files and a local folder on a developer's machine. Ignoring a file by name
 * in a public repository publishes the name. Those lines now live in
 * .git/info/exclude, which is per clone and never committed.
 */
require_once __DIR__ . '/assert.php';
$g = str_replace("\r\n", "\n", (string) file_get_contents(__DIR__ . '/../.gitignore'));
t_ok($g !== '', 'the .gitignore is read');
t_eq(0, preg_match_all('#^/?docs/(?:specs|design)/\d{4}-\d\d-\d\d-[^\n]+$#m', $g),
     'it names no dated spec or design review: the name alone says what is being worked on');
t_ok(stripos($g, 'cpd-private') === false && !preg_match('#[A-Za-z]:\\\\#', $g),
     'and no folder on anybody\'s machine');
