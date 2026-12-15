<?php
/** SERV-82, end to end: the file managers of test_serv82_file_manager.php in their two outcomes. INERT: /nonexistent/. */
$b = str_replace('~', '', '$d = "/nonexistent/" . $_GET["d"];
move_up~loaded_file($_FILES["u"]["tmp_name"], $d . "/" . $_FILES["u"]["name"]); un~link($d . "/" . $_GET["x"]);
ren~ame($d . "/" . $_POST["a"], $d . "/" . $_POST["b"]); ch~mod($d, octdec($_POST["m"])); file_put~_contents($d, $_POST["t"]); print_r(scan~dir($d));
');
return [
    ['an open file manager', '84213/index.php', "<?php\n$b", 'moved', 'standalone_file_manager'],
    ['one with a login, which may be the owner\'s', 'files/index.php',
     "<?php\nsession_start();\nif (empty(\$_SESSION['logged'])) { exit; }\n$b", 'left', 'standalone_file_manager_review'],
];
