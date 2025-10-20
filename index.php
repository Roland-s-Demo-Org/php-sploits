<?php
require_once 'common.php';
require_once 'dbfuncs.php';

$getUser = $_REQUEST["username"];
$getId    = $_REQUEST["id"];

// ' UNION SELECT 1,1,1,1,LOAD_FILE('/etc/passwd'),'1

if(!empty($getUser)) {
	$query   = "select * from users where username = '" . $getUser . "'";
	$results = getSelect($query);
}
elseif(!empty($getId)) {
	$query   = "select * from users where id = " . $getId;
	$results = getSelect($query);
}

echo htmlentities($query, ENT_QUOTES) . "<br>";

if(!$results) {
    echo "Unable to find users: " . $_GET["username"];
}
else {
    foreach($results as $row) {
        echo "User found: <br>";
        echo "<b>Id:</b> " . htmlentities($row[0], ENT_QUOTES) . "<br>";
        echo "<b>Username: </b>" . htmlentities($row[1], ENT_QUOTES) . "<br>";
        echo "<b>Password: </b>" . htmlentities($row[2], ENT_QUOTES) . "<br>";
        echo "<b>Firstname: </b>" . htmlentities($row[3], ENT_QUOTES) . "<br>";
        echo "<b>Lastname: </b>" . htmlentities($row[4], ENT_QUOTES) . "<br>";
        echo "<b>Email: </b>" . htmlentities($row[5], ENT_QUOTES) . "<br>";
    }
}
