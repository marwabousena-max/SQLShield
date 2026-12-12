<?php
ob_start();

if (session_status() === PHP_SESSION_NONE) {
    if (!session_start()) {
        die("Unable to start PHP session.");
    }
}

$pdo = null;
$message = "";
$results = [];

try {
    $pdo = new PDO(
        "mysql:host=db;dbname=sqlshield;charset=utf8mb4",
        "sqluser",
        "sqlpass",
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
        ]
    );
} catch (PDOException $e) {
    die("Database connection failed. Start Docker and try again.");
}

// LOGOUT
if (isset($_POST['logout'])) {
    $_SESSION = [];
    session_destroy();
    header("Location: index.php");
    exit;
}

// LOGIN - VULNERABLE VERSION (Authentication Bypass)
if (isset($_POST['login'])) {
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    try {
        $sql = "SELECT id, username, password FROM users WHERE username = '$username' AND password = '$password'";
        $stmt = $pdo->query($sql);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($user) {
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            $message = "Login successful! Welcome " . $user['username'];
        } else {
            $message = "Invalid username or password.";
        }
    } catch (PDOException $e) {
        $message = "SQL Error: " . $e->getMessage();
    }
}

// SEARCH - VULNERABLE VERSION (UNION-Based SQL Injection)
if (isset($_POST['search'])) {
    if (!isset($_SESSION['user_id'])) {
        $message = "Access denied. Please login first.";
    } else {
        $term = $_POST['search_term'] ?? '';

        try {
            $sql = "SELECT id, username, email FROM users WHERE username LIKE '%$term%' OR email LIKE '%$term%'";
            $stmt = $pdo->query($sql);
            $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (PDOException $e) {
            $message = "SQL Error: " . $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SQLShield - Vulnerable Version</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        * { box-sizing: border-box; }
        body { margin: 0; font-family: Arial, sans-serif; background: #f5f7fa; color: #333; }
        header { background: white; padding: 20px 50px; border-bottom: 1px solid #e5e9ef; }
        header h1 { margin: 0; color: #c0392b; font-size: 25px; }
        header p { color: #888; margin: 6px 0 0; font-size: 14px; }
        .container { max-width: 900px; margin: 55px auto; padding: 20px; }
        .welcome { text-align: center; margin-bottom: 35px; }
        .cards { display: grid; grid-template-columns: 1fr 1fr; gap: 25px; }
        .card { background: white; padding: 30px; border-radius: 12px; border: 1px solid #e7eaf0; box-shadow: 0 3px 12px rgba(0,0,0,0.04); }
        .card h2 { color: #c0392b; font-size: 21px; margin-top: 0; }
        input { width: 100%; padding: 13px; margin-bottom: 14px; border: 1px solid #dce1e8; border-radius: 7px; font-size: 14px; }
        button { width: 100%; padding: 13px; border: none; border-radius: 7px; background: #c0392b; color: white; font-size: 15px; cursor: pointer; }
        button:hover { background: #a93226; }
        .message { background: #fdecea; color: #c0392b; padding: 15px; margin-top: 25px; border-radius: 8px; }
        .results { background: white; padding: 25px; margin-top: 25px; border-radius: 12px; border: 1px solid #e7eaf0; overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { padding: 13px; text-align: left; border-bottom: 1px solid #eee; }
        th { color: #c0392b; background: #f5f7fa; }
    </style>
</head>
<body>
<header>
    <h1>SQLShield</h1>
    <p>SQL Injection Security Testing Lab - Vulnerable Version</p>
</header>
<div class="container">
    <div class="welcome">
        <h2>Welcome to SQLShield</h2>
        <p>Vulnerable Application - Unprotected Authentication and Search</p>
    </div>
    <div class="cards">
        <div class="card">
            <h2>Login</h2>
            <form method="POST">
                <input name="username" placeholder="Username" required>
                <input name="password" type="password" placeholder="Password" required>
                <button name="login" type="submit">Login</button>
            </form>
            <?php if (isset($_SESSION['user_id'])): ?>
                <p>Logged in as: <?= htmlspecialchars($_SESSION['username'], ENT_QUOTES, 'UTF-8') ?></p>
                <form method="POST"><button name="logout" type="submit">Logout</button></form>
            <?php endif; ?>
        </div>
        <?php if (isset($_SESSION['user_id'])): ?>
            <div class="card">
                <h2>Search Users</h2>
                <form method="POST">
                    <input name="search_term" placeholder="Username or email" required>
                    <button name="search" type="submit">Search</button>
                </form>
            </div>
        <?php endif; ?>
    </div>
    <?php if (!empty($message)): ?>
        <div class="message"><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>
    <?php if (!empty($results)): ?>
        <div class="results">
            <h2>Search Results</h2>
            <table>
                <tr><th>ID</th><th>Username</th><th>Email</th></tr>
                <?php foreach ($results as $row): ?>
                    <tr>
                        <td><?= htmlspecialchars((string)$row['id'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($row['username'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($row['email'], ENT_QUOTES, 'UTF-8') ?></td>
                    </tr>
                <?php endforeach; ?>
            </table>
        </div>
    <?php endif; ?>
</div>
</body>
</html>