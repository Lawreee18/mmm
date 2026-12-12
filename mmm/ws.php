<?php
session_start();
require_once __DIR__ . "/db.php";   // provides $conn and $db_error

$message = "";
$error   = $db_error;
$self    = basename($_SERVER["SCRIPT_NAME"]);

// Helper: escape output to prevent XSS
function e($value): string {
    return htmlspecialchars((string) $value, ENT_QUOTES, "UTF-8");
}

// ---------- LOGOUT ----------
if (isset($_GET["action"]) && $_GET["action"] === "logout") {
    $_SESSION = [];
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(session_name(), "", time() - 42000,
            $params["path"], $params["domain"], $params["secure"], $params["httponly"]);
    }
    session_destroy();
    header("Location: " . $self . "?logged_out=1");
    exit;
}

if (isset($_GET["logged_out"])) {
    $message = "You have been logged out.";
}

// ---------- REGISTER & LOGIN ----------
if ($conn && $_SERVER["REQUEST_METHOD"] === "POST") {
    $form_type = $_POST["form_type"] ?? "";
    $username  = trim($_POST["username"] ?? "");
    $password  = $_POST["password"] ?? "";

    if ($username === "" || $password === "") {
        $error = "Username and password are required.";
    } elseif (strlen($username) < 3 || strlen($username) > 50) {
        $error = "Username must be between 3 and 50 characters.";
    } elseif (strlen($password) < 6) {
        $error = "Password must be at least 6 characters.";
    } else {
        try {
            if ($form_type === "register") {
                $hashed_password = password_hash($password, PASSWORD_DEFAULT);
                $default_role    = "user";

                $stmt = mysqli_prepare($conn,
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)");
                mysqli_stmt_bind_param($stmt, "sss", $username, $hashed_password, $default_role);
                mysqli_stmt_execute($stmt);
                mysqli_stmt_close($stmt);

                $message = "Registration successful! You can now log in.";

            } elseif ($form_type === "login") {
                $stmt = mysqli_prepare($conn,
                    "SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1");
                mysqli_stmt_bind_param($stmt, "s", $username);
                mysqli_stmt_execute($stmt);
                $result = mysqli_stmt_get_result($stmt);
                $user   = mysqli_fetch_assoc($result);
                mysqli_stmt_close($stmt);

                if ($user && password_verify($password, $user["password_hash"])) {
                    session_regenerate_id(true);
                    $_SESSION["user_id"]  = (int) $user["id"];
                    $_SESSION["username"] = $user["username"];
                    $_SESSION["role"]     = $user["role"];

                    header("Location: " . $self);
                    exit;
                } else {
                    $error = "Invalid username or password.";
                }
            }
        } catch (mysqli_sql_exception $ex) {
            if ((int) $ex->getCode() === 1062) {
                $error = "That username is already taken.";
            } else {
                $error = "A database error occurred while processing your request.";
            }
        } catch (Throwable $ex) {
            $error = "Something went wrong. Please try again.";
        }
    }
}

// ---------- CURRENT SESSION STATE ----------
$is_logged_in = !empty($_SESSION["user_id"]);
$current_user = $_SESSION["username"] ?? "";
$current_role = $_SESSION["role"] ?? "guest";

// Refresh role from the database so changes in phpMyAdmin apply immediately
if ($is_logged_in && $conn) {
    try {
        $stmt = mysqli_prepare($conn, "SELECT username, role FROM users WHERE id = ? LIMIT 1");
        $uid  = (int) $_SESSION["user_id"];
        mysqli_stmt_bind_param($stmt, "i", $uid);
        mysqli_stmt_execute($stmt);
        $row = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));
        mysqli_stmt_close($stmt);

        if ($row) {
            $current_user     = $row["username"];
            $current_role     = $row["role"];
            $_SESSION["role"] = $row["role"];
        } else {
            $_SESSION = [];
            session_destroy();
            header("Location: " . $self);
            exit;
        }
    } catch (Throwable $ex) {
        // Keep using the role stored in the session
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Auth, Sessions &amp; Roles Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px; }
        .card { border: 1px solid #1808a3; border-radius: 6px; padding: 16px; margin-bottom: 20px; }
        .msg { padding: 10px; border-radius: 4px; margin-bottom: 16px; background: #eee6f7; color: #155724; }
        .err { padding: 10px; border-radius: 4px; margin-bottom: 16px; background: #fdecea; color: #721c24; }
        .admin-box { border: 2px solid #2b6cb0; background: #ebf8ff; padding: 14px; border-radius: 6px; margin-top: 12px; }
        label { display: block; margin-top: 10px; }
        input { padding: 8px; width: 100%; max-width: 320px; margin-top: 4px; }
        button { margin-top: 12px; padding: 8px 16px; cursor: pointer; }
    </style>
</head>
<body>
    <h1>Authentication, Sessions &amp; Authorization Demo</h1>

    <?php if ($message !== ""): ?>
        <div class="msg"><?= e($message) ?></div>
    <?php endif; ?>

    <?php if ($error !== ""): ?>
        <div class="err"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if (!$is_logged_in): ?>
        <div class="card">
            <h2>Register</h2>
            <form method="POST" action="">
                <input type="hidden" name="form_type" value="register">
                <label>Username: <input type="text" name="username" required></label>
                <label>Password: <input type="password" name="password" required></label>
                <button type="submit">Create Account</button>
            </form>
        </div>

        <div class="card">
            <h2>Login</h2>
            <form method="POST" action="">
                <input type="hidden" name="form_type" value="login">
                <label>Username: <input type="text" name="username" required></label>
                <label>Password: <input type="password" name="password" required></label>
                <button type="submit">Log In</button>
            </form>
        </div>
    <?php else: ?>
        <div class="card">
            <h2>Authenticated Dashboard</h2>
            <p><strong>Logged in as:</strong> <?= e($current_user) ?></p>
            <p><strong>Role:</strong> <?= e($current_role) ?></p>
            <p><a href="?action=logout">Log Out</a></p>

            <?php if ($current_role === "admin"): ?>
                <div class="admin-box">
                    <h3>Admin-Only Authorization Panel</h3>
                    <p>Only users with the <code>admin</code> role can view this restricted area.</p>
                </div>
            <?php else: ?>
                <p><em>Standard user view: Admin controls are hidden because your role is "<?= e($current_role) ?>".</em></p>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</body>
</html>
