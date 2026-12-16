<?php
session_start();

$host = "db";
$dbname = "sqlshield";
$dbUser = "sqluser";
$dbPassword = "sqlpass";

try {
    $pdo = new PDO(
        "mysql:host=$host;dbname=$dbname;charset=utf8mb4",
        $dbUser,
        $dbPassword
    );
} catch (PDOException $e) {
    error_log($e->getMessage());
    http_response_code(500);
    exit("Database connection failed.");
}

$error = "";
$success = "";
$results = [];

// LOGIN
if (isset($_POST["login"])) {
    $username = $_POST["username"] ?? "";
    $password = $_POST["password"] ?? "";

    $stmt = $pdo->prepare(
        "SELECT id, username, password FROM users WHERE username = ? LIMIT 1"
    );
    $stmt->execute([$username]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($user && password_verify($password, $user["password"])) {
        $_SESSION["user_id"] = $user["id"];
        $_SESSION["username"] = $user["username"];
        $success = "Login successful.";
    } else {
        $error = "Invalid username or password.";
    }
}

// SEARCH USERS
if (isset($_POST["search"]) && isset($_SESSION["user_id"])) {
    $searchTerm = $_POST["search_term"] ?? "";

    $stmt = $pdo->prepare(
        "SELECT username, email FROM users
         WHERE username LIKE ? OR email LIKE ?"
    );

    $searchValue = "%" . $searchTerm . "%";
    $stmt->execute([$searchValue, $searchValue]);
    $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
}

// LOGOUT
if (isset($_POST["logout"])) {
    $_SESSION = [];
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
    <title>SQLShield Vulnerable Application</title>
</head>
<body>

<h1>SQLShield - Vulnerable Application</h1>

<?php if ($error !== ""): ?>
    <p style="color:red;"><?php echo $error; ?></p>
<?php endif; ?>

<?php if ($success !== ""): ?>
    <p style="color:green;"><?php echo $success; ?></p>
<?php endif; ?>

<?php if (!isset($_SESSION["user_id"])): ?>

    <h2>Login</h2>

    <form method="POST">
        <label>Username:</label>
        <input type="text" name="username" required>
        <br>

        <label>Password:</label>
        <input type="password" name="password" required>
        <br>

        <button type="submit" name="login">Login</button>
    </form>

<?php else: ?>

    <p>Welcome, <?php echo $_SESSION["username"]; ?>!</p>

    <h2>Search Users</h2>

    <form method="POST">
        <input
            type="text"
            name="search_term"
            placeholder="Search by username or email"
        >
        <button type="submit" name="search">Search</button>
    </form>

    <?php if (count($results) > 0): ?>
        <h3>Search Results</h3>
        <ul>
            <?php foreach ($results as $row): ?>
                <li>
                    <?php echo $row["username"]; ?>
                    -
                    <?php echo $row["email"]; ?>
                </li>
            <?php endforeach; ?>
        </ul>
    <?php elseif (isset($_POST["search"])): ?>
        <p>No users found.</p>
    <?php endif; ?>

    <form method="POST">
        <button type="submit" name="logout">Logout</button>
    </form>

<?php endif; ?>

</body>
</html>
