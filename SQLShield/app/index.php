<?php
// IMPORTANT: Save this file as UTF-8 WITHOUT BOM.
// There must be absolutely nothing before this opening PHP tag.

// Buffer output before sending anything to the browser.
ob_start();

// SESSION INITIALIZATION
if (session_status() === PHP_SESSION_NONE) {
    if (!session_start()) {
        die("Unable to start PHP session.");
    }
}

$pdo = null;
$message = "";
$results = [];

// DATABASE CONNECTION
try {

    $pdo = new PDO(
        "mysql:host=db;dbname=sqlshield;charset=utf8mb4",
        "sqluser",
        "sqlpass",
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false
        ]
    );

} catch (PDOException $e) {

    die("Database connection failed. Start Docker and try again.");

}


// ==============================
// LOGOUT
// ==============================

if (isset($_POST['logout'])) {

    if (session_status() === PHP_SESSION_ACTIVE) {

        // Clear all session data.
        $_SESSION = [];

        // Remove the session cookie.
        if (ini_get("session.use_cookies")) {

            $params = session_get_cookie_params();

            setcookie(
                session_name(),
                '',
                [
                    'expires' => time() - 42000,
                    'path' => $params['path'],
                    'domain' => $params['domain'],
                    'secure' => $params['secure'],
                    'httponly' => $params['httponly'],
                    'samesite' => $params['samesite'] ?? 'Lax'
                ]
            );
        }

        // Destroy the active session.
        session_destroy();
    }

    header("Location: index.php");
    exit;
}


// ==============================
// LOGIN - SECURE VERSION
// ==============================

if (isset($_POST['login'])) {

    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    try {

        $sql = "SELECT id, username, password
                FROM users
                WHERE username = :username";

        $stmt = $pdo->prepare($sql);

        $stmt->execute([
            'username' => $username
        ]);

        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        // Supports both existing plaintext passwords
        // and passwords migrated to password_hash().

        $passwordValid = false;

        if ($user) {

            $storedPassword = $user['password'];

            if (password_get_info($storedPassword)['algo'] !== null) {

                $passwordValid = password_verify(
                    $password,
                    $storedPassword
                );

            } else {

                $passwordValid = ($storedPassword === $password);

            }
        }

        if ($user && $passwordValid) {

            session_regenerate_id(true);

            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];

            $message = "Login successful! Welcome " . $user['username'];

        } else {

            $message = "Invalid username or password.";

        }

    } catch (PDOException $e) {

        $message = "Login error.";

    }
}


// ==============================
// SEARCH - SECURE VERSION
// ==============================

if (isset($_POST['search'])) {

    if (!isset($_SESSION['user_id'])) {

        $message = "Access denied. Please login first.";

    } else {

        $term = trim($_POST['search_term'] ?? '');

        try {

            $sql = "SELECT id, username, email
                    FROM users
                    WHERE username LIKE :username
                    OR email LIKE :email";

            $stmt = $pdo->prepare($sql);

            $stmt->execute([
                'username' => '%' . $term . '%',
                'email' => '%' . $term . '%'
            ]);

            $results = $stmt->fetchAll(PDO::FETCH_ASSOC);

        } catch (PDOException $e) {

            $message = "Search query error.";

        }
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <title>SQLShield -Vulnerable version</title>

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            font-family: Arial, sans-serif;
            background: #f5f7fa;
            color: #333;
        }

        header {
            background: white;
            padding: 20px 50px;
            border-bottom: 1px solid #e5e9ef;
        }

        header h1 {
            margin: 0;
            color: #477fb9;
            font-size: 25px;
        }

        header p {
            color: #888;
            margin: 6px 0 0;
            font-size: 14px;
        }

        .container {
            max-width: 900px;
            margin: 55px auto;
            padding: 20px;
        }

        .welcome {
            text-align: center;
            margin-bottom: 35px;
        }

        .welcome h2 {
            font-size: 28px;
            margin-bottom: 10px;
        }

        .welcome p {
            color: #888;
        }

        .cards {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 25px;
        }

        .card {
            background: white;
            padding: 30px;
            border-radius: 12px;
            border: 1px solid #e7eaf0;
            box-shadow: 0 3px 12px rgba(0,0,0,0.04);
        }

        .card h2 {
            color: #477fb9;
            font-size: 21px;
            margin-top: 0;
        }

        .card p {
            color: #888;
            font-size: 14px;
            margin-bottom: 20px;
        }

        input {
            width: 100%;
            padding: 13px;
            margin-bottom: 14px;
            border: 1px solid #dce1e8;
            border-radius: 7px;
            font-size: 14px;
        }

        input:focus {
            border-color: #6699cc;
            outline: none;
        }

        button {
            width: 100%;
            padding: 13px;
            border: none;
            border-radius: 7px;
            background: #477fb9;
            color: white;
            font-size: 15px;
            cursor: pointer;
        }

        button:hover {
            background: #35699e;
        }

        .message {
            background: #eaf2fb;
            color: #35699e;
            padding: 15px;
            margin-top: 25px;
            border-radius: 8px;
        }

        .results {
            background: white;
            padding: 25px;
            margin-top: 25px;
            border-radius: 12px;
            border: 1px solid #e7eaf0;
            overflow-x: auto;
        }

        .results h2 {
            color: #477fb9;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }

        th, td {
            padding: 13px;
            text-align: left;
            border-bottom: 1px solid #eee;
        }

        th {
            color: #477fb9;
            background: #f5f7fa;
        }

        footer {
            text-align: center;
            color: #999;
            padding: 25px;
            font-size: 13px;
        }

        @media (max-width: 650px) {

            .cards {
                grid-template-columns: 1fr;
            }

            header {
                padding: 20px;
            }

        }

    </style>

</head>

<body>

<header>
    <h1>SQLShield</h1>
    <p>SQL Injection Security Testing Lab - Secure Version</p>
</header>

<div class="container">

    <div class="welcome">
        <h2>Welcome to SQLShield</h2>
        <p>Secure Application - Protected Authentication and Search</p>
    </div>

    <div class="cards">

        <div class="card">

            <h2>Login</h2>
            <p>Enter your account information.</p>

            <form method="POST">

                <input
                    name="username"
                    placeholder="Username"
                    required
                >

                <input
                    name="password"
                    type="password"
                    placeholder="Password"
                    required
                >

                <button name="login" type="submit">
                    Login
                </button>

            </form>

            <?php if (isset($_SESSION['user_id'])): ?>

                <p>
                    Logged in as:
                    <?= htmlspecialchars(
                        $_SESSION['username'],
                        ENT_QUOTES,
                        'UTF-8'
                    ) ?>
                </p>

                <form method="POST">
                    <button name="logout" type="submit">
                        Logout
                    </button>
                </form>

            <?php endif; ?>

        </div>

        <?php if (isset($_SESSION['user_id'])): ?>

            <div class="card">

                <h2>Search Users</h2>
                <p>Search for users in the database.</p>

                <form method="POST">

                    <input
                        name="search_term"
                        placeholder="Username or email"
                        required
                    >

                    <button name="search" type="submit">
                        Search
                    </button>

                </form>

            </div>

        <?php endif; ?>

    </div>

    <?php if (!empty($message)): ?>

        <div class="message">
            <?= htmlspecialchars(
                $message,
                ENT_QUOTES,
                'UTF-8'
            ) ?>
        </div>

    <?php endif; ?>

    <?php if (!empty($results)): ?>

        <div class="results">

            <h2>Search Results</h2>

            <table>

                <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Email</th>
                </tr>

                <?php foreach ($results as $row): ?>

                    <tr>

                        <td>
                            <?= htmlspecialchars(
                                (string)$row['id'],
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </td>

                        <td>
                            <?= htmlspecialchars(
                                $row['username'],
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </td>

                        <td>
                            <?= htmlspecialchars(
                                $row['email'],
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </td>

                    </tr>

                <?php endforeach; ?>

            </table>

        </div>

    <?php endif; ?>

</div>

<!-- <footer>
    SQLShield | CET231 Cyber & Information Security | 2026
</footer> -->

</body>
</html>
