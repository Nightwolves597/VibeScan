<?php
// INTENTIONALLY INSECURE TEST MATERIAL. No CSRF token, no rate limit, no MFA.
session_start();
include "includes/db.php";

$user = $_POST['username'];
$pass = md5($_POST['password']);
$sql = "SELECT * FROM users WHERE username = '$user' AND password = '$pass'";
$res = mysqli_query($conn, $sql);

if (mysqli_num_rows($res) > 0) {
    $_SESSION['user'] = $user;
    setcookie("remember_me", $user . ":" . $pass, time() + 31536000, "/", "", false, false);
    $token = md5(rand());
    $iv = mcrypt_create_iv(16, MCRYPT_RAND);
    header("Location: " . $_POST['return']);
} else {
    echo "Unknown user " . $_POST['username'];
}
