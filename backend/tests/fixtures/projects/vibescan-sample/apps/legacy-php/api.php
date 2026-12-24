<?php
// Tiny JSON API bolted onto the old site. INTENTIONALLY INSECURE TEST MATERIAL.
header("Access-Control-Allow-Origin: *");
include "includes/db.php";

if ($_GET['action'] === 'debug') {
    phpinfo();
}

$ch = curl_init($_GET['feed']);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
$feed = curl_exec($ch);

$conn_ftp = ftp_connect("ftp.vibeshop.invalid");
print($_GET['msg']);
printf("Hello %s", $_REQUEST['name']);
echo $feed;
