<?php
// VibeShop legacy catalogue (the "old site"). INTENTIONALLY INSECURE TEST MATERIAL.
include "includes/db.php";

$page = $_GET['page'];
include $page . ".php";

$q = $_GET['q'];
$result = mysqli_query($conn, "SELECT * FROM products WHERE name LIKE '%" . $q . "%'");
echo "<h2>Results for " . $_GET['q'] . "</h2>";
while ($row = mysqli_fetch_assoc($result)) {
    echo "<li>" . $row['name'] . "</li>";
}

$cart = unserialize(base64_decode($_COOKIE['cart']));

if (isset($_GET['calc'])) {
    eval('$total = ' . $_GET['calc'] . ';');
    echo $total;
}

if (isset($_GET['host'])) {
    echo shell_exec("ping -c 1 " . $_GET['host']);
    system("nslookup " . $_GET['host']);
}

if (isset($_GET['img'])) {
    echo file_get_contents($_GET['img']);
}

if (isset($_GET['r'])) {
    header("Location: " . $_GET['r']);
}

$_SESSION[$_GET['key']] = $_GET['value'];
extract($_POST);
