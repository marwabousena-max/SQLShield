<?php
session_start();

// DATABASE CONNECTION
$host = "db";
$dbname = "sqlshield";
$dbUser = "secureuser";
$dbPassword = "securepass";

try {
    $pdo = new PDO(
        "mysql:host=$host;dbname=$dbname;charset=utf8mb4",
        $dbUser,
        $dbPassword,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );
} catch (PDOException $e) {
    die("Database connection failed.");
}

$error = "";
$success = "";
$results = [];

// LOGIN
if (isset($_POST["login"])) {

    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";

    // INPUT VALIDATION
    if (
        !preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username) ||
        strlen($password) < 1 ||
        strlen($password) > 255
    ) {
        $error = "Invalid input.";
    } else {

        $stmt = $pdo->prepare(
            "SELECT id, username, password FROM users WHERE username = ? LIMIT 1"
        );
        $stmt->execute([$username]);

        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        // Support both bcrypt-hashed passwords and unmigrated seed passwords.
        $passwordValid = false;
        if ($user) {
            $storedPassword = $user["password"];
            if (password_get_info($storedPassword)["algo"] !== null) {
                $passwordValid = password_verify($password, $storedPassword);
            } else {
                $passwordValid = hash_equals($storedPassword, $password);
            }
        }

        if ($user && $passwordValid) {
            session_regenerate_id(true);
            $_SESSION["user_id"] = $user["id"];
            $_SESSION["username"] = $user["username"];
            $success = "Login successful.";
        } else {
            $error = "Invalid username or password.";
        }
    }
}

// SEARCH USERS
if (isset($_POST["search"]) && isset($_SESSION["user_id"])) {

    $searchTerm = trim($_POST["search_term"] ?? "");

    // INPUT VALIDATION
    if (
        strlen($searchTerm) < 1 ||
        strlen($searchTerm) > 100 ||
        !preg_match('/^[a-zA-Z0-9@._-]+$/', $searchTerm)
    ) {
        $error = "Invalid search input.";
    } else {

        // PREPARED STATEMENT
        $stmt = $pdo->prepare(
            "SELECT username, email FROM users
             WHERE username LIKE ? OR email LIKE ?"
        );

        $searchValue = "%" . $searchTerm . "%";
        $stmt->execute([$searchValue, $searchValue]);

        $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
    }
}

// LOGOUT
if (isset($_POST["logout"])) {
    $_SESSION = [];
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            "",
            time() - 42000,
            $params["path"],
            $params["domain"],
            $params["secure"],
            $params["httponly"]
        );
    }
    session_destroy();
    header("Location: index.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SQLShield - Secure Application</title>
    <style>
        :root {
            --bg: #f4f6f9;
            --card: #ffffff;
            --text: #1f2937;
            --muted: #6b7280;
            --border: #d1d5db;
            --accent: #0f766e;
            --accent-hover: #115e59;
            --accent-soft: #f0fdfa;
            --success-bg: #ecfdf5;
            --success-fg: #065f46;
            --success-border: #a7f3d0;
            --error-bg: #fef2f2;
            --error-fg: #991b1b;
            --error-border: #fecaca;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
        }

        .topbar {
            background: var(--card);
            border-bottom: 1px solid #e5e7eb;
            padding: 16px 32px;
        }

        .topbar .brand {
            margin: 0;
            font-size: 22px;
            font-weight: 700;
            color: var(--accent);
        }

        .topbar .subtitle {
            margin: 2px 0 0;
            font-size: 13px;
            color: var(--muted);
        }

        .container {
            max-width: 960px;
            margin: 44px auto;
            padding: 0 20px;
        }

        .hero {
            text-align: center;
            margin-bottom: 30px;
        }

        .hero h1 {
            margin: 0 0 8px;
            font-size: 28px;
            color: var(--text);
        }

        .hero p {
            margin: 0;
            color: var(--muted);
            font-size: 15px;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
            gap: 24px;
            align-items: start;
        }

        .card {
            background: var(--card);
            border-radius: 12px;
            padding: 28px;
            box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
        }

        .card h2 {
            margin: 0 0 18px;
            font-size: 20px;
            color: var(--accent);
        }

        label {
            display: block;
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 6px;
            color: var(--text);
        }

        input[type="text"],
        input[type="password"] {
            width: 100%;
            padding: 12px 14px;
            margin-bottom: 14px;
            border: 1px solid var(--border);
            border-radius: 8px;
            font-size: 15px;
            background: #fff;
        }

        input[type="text"]:focus,
        input[type="password"]:focus {
            outline: none;
            border-color: var(--accent);
            box-shadow: 0 0 0 3px rgba(15, 118, 110, 0.14);
        }

        button {
            width: 100%;
            padding: 12px;
            border: 0;
            border-radius: 8px;
            background: var(--accent);
            color: #ffffff;
            font-size: 15px;
            font-weight: 600;
            cursor: pointer;
        }

        button:hover {
            background: var(--accent-hover);
        }

        .session-info {
            margin: 0 0 16px;
            font-size: 15px;
            color: var(--text);
        }

        .results-box {
            margin-top: 18px;
            padding-top: 14px;
            border-top: 1px solid #e5e7eb;
        }

        .results-box h3 {
            margin: 0 0 10px;
            font-size: 15px;
            color: var(--accent);
        }

        .results-list {
            list-style: none;
            padding: 0;
            margin: 0;
        }

        .results-list li {
            padding: 8px 12px;
            margin-bottom: 6px;
            border-radius: 8px;
            background: var(--accent-soft);
            font-size: 14px;
        }

        .banner {
            margin-top: 24px;
            padding: 14px 18px;
            border-radius: 8px;
            font-size: 14px;
            border: 1px solid transparent;
        }

        .banner-success {
            background: var(--success-bg);
            color: var(--success-fg);
            border-color: var(--success-border);
        }

        .banner-error {
            background: var(--error-bg);
            color: var(--error-fg);
            border-color: var(--error-border);
        }
    </style>
</head>
<body>

<header class="topbar">
    <div class="brand">SQLShield</div>
    <div class="subtitle">SQL Injection Security Testing Lab - Secure Version</div>
</header>

<main class="container">
    <section class="hero">
        <h1>Welcome to SQLShield</h1>
        <p>Secure Application - Parameterized Authentication and Search</p>
    </section>

    <div class="grid">
        <section class="card">
            <?php if (!isset($_SESSION["user_id"])): ?>
                <h2>Login</h2>
                <form method="POST">
                    <label for="username">Username</label>
                    <input id="username" type="text" name="username" required maxlength="30" autocomplete="username">

                    <label for="password">Password</label>
                    <input id="password" type="password" name="password" required maxlength="255" autocomplete="current-password">

                    <button type="submit" name="login">Login</button>
                </form>
            <?php else: ?>
                <h2>Session</h2>
                <p class="session-info">
                    Logged in as: <strong><?php echo htmlspecialchars($_SESSION["username"], ENT_QUOTES, 'UTF-8'); ?></strong>
                </p>
                <form method="POST">
                    <button type="submit" name="logout">Logout</button>
                </form>
            <?php endif; ?>
        </section>

        <section class="card">
            <h2>Search Users</h2>
            <?php if (isset($_SESSION["user_id"])): ?>
                <form method="POST">
                    <label for="search_term">Username or email</label>
                    <input
                        id="search_term"
                        type="text"
                        name="search_term"
                        placeholder="Search by username or email"
                        maxlength="100"
                        required
                    >
                    <button type="submit" name="search">Search</button>
                </form>

                <?php if (count($results) > 0): ?>
                    <div class="results-box">
                        <h3>Search Results</h3>
                        <ul class="results-list">
                            <?php foreach ($results as $row): ?>
                                <li>
                                    <?php echo htmlspecialchars($row["username"], ENT_QUOTES, 'UTF-8'); ?>
                                    -
                                    <?php echo htmlspecialchars($row["email"], ENT_QUOTES, 'UTF-8'); ?>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                <?php elseif (isset($_POST["search"]) && $error === ""): ?>
                    <div class="results-box">
                        <p class="session-info">No users found.</p>
                    </div>
                <?php endif; ?>
            <?php else: ?>
                <p class="session-info">Sign in first to search user records.</p>
            <?php endif; ?>
        </section>
    </div>

    <?php if ($error !== ""): ?>
        <div class="banner banner-error">
            <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
        </div>
    <?php endif; ?>

    <?php if ($success !== ""): ?>
        <div class="banner banner-success">
            <?php echo htmlspecialchars($success, ENT_QUOTES, 'UTF-8'); ?>
        </div>
    <?php endif; ?>
</main>

</body>
</html>
