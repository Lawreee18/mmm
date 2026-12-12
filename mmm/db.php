<?php
// db.php - connects to MySQL and auto-creates the "mmm" database and "users" table if missing (XAMPP defaults)

$db_server = "localhost";
$db_user   = "root";
$db_pass   = "";       // XAMPP default is empty
$db_name   = "mmm";

// Throw exceptions on MySQL errors so try/catch works
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$conn     = null;
$db_error = "";

try {
    // 1. Connect to the server (no database selected yet)
    $conn = mysqli_connect($db_server, $db_user, $db_pass);

    // 2. Create the database if it doesn't exist, then select it
    mysqli_query($conn, "CREATE DATABASE IF NOT EXISTS `$db_name` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    mysqli_select_db($conn, $db_name);
    mysqli_set_charset($conn, "utf8mb4");

    // 3. Create the users table if it doesn't exist
    mysqli_query($conn, "
        CREATE TABLE IF NOT EXISTS users (
            id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            username      VARCHAR(50)  NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role          VARCHAR(20)  NOT NULL DEFAULT 'user',
            created_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB
    ");
} catch (Throwable $ex) {
    $conn     = null;
    $db_error = "Database connection failed. Is MySQL running in XAMPP?";
}
