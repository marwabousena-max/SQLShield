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
        $dbPassword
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
    <title>SQLShield Secure Application</title>
</head>
<body>

<h1>SQLShield - Secure Application</h1>

<?php if ($error !== ""): ?>
    <p style="color:red;">
        <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
    </p>
<?php endif; ?>

<?php if ($success !== ""): ?>
    <p style="color:green;">
        <?php echo htmlspecialchars($success, ENT_QUOTES, 'UTF-8'); ?>
    </p>
<?php endif; ?>

<?php if (!isset($_SESSION["user_id"])): ?>

    <h2>Login</h2>

    <form method="POST">
        <label>Username:</label>
        <input type="text" name="username" required maxlength="30">

        <br>

        <label>Password:</label>
        <input type="password" name="password" required maxlength="255">

        <br>

        <button type="submit" name="login">Login</button>
    </form>

<?php else: ?>

    <p>
        Welcome,
        <?php echo htmlspecialchars($_SESSION["username"], ENT_QUOTES, 'UTF-8'); ?>!
    </p>

    <h2>Search Users</h2>

    <form method="POST">
        <input
            type="text"
            name="search_term"
            placeholder="Search by username or email"
            maxlength="100"
            required
        >
        <button type="submit" name="search">Search</button>
    </form>

    <?php if (count($results) > 0): ?>

        <h3>Search Results</h3>

        <ul>
            <?php foreach ($results as $row): ?>
                <li>
                    <?php echo htmlspecialchars($row["username"], ENT_QUOTES, 'UTF-8'); ?>
                    -
                    <?php echo htmlspecialchars($row["email"], ENT_QUOTES, 'UTF-8'); ?>
                </li>
            <?php endforeach; ?>
        </ul>

    <?php elseif (isset($_POST["search"]) && $error === ""): ?>

        <p>No users found.</p>

    <?php endif; ?>

    <form method="POST">
        <button type="submit" name="logout">Logout</button>
    </form>

<?php endif; ?>

</body>
</html>
