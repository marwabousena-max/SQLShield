
<!-- <?php -->


// try {

//     $pdo = new PDO(
//         "mysql:host=db;dbname=sqlshield;charset=utf8mb4",
//         "sqluser",
//         "sqlpass"
//     );

//     $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

//     // Increase password column size
//     $pdo->exec(
//         "ALTER TABLE users MODIFY password VARCHAR(255) NOT NULL"
//     );

//     // Get all users
//     $stmt = $pdo->query(
//         "SELECT id, password FROM users"
//     );

//     $users = $stmt->fetchAll(PDO::FETCH_ASSOC);

//     $update = $pdo->prepare(
//         "UPDATE users SET password = :password WHERE id = :id"
//     );

//     $count = 0;

//     foreach ($users as $user) {

//         // Skip already hashed passwords
//         if (password_get_info($user['password'])['algo'] !== null) {
//             continue;
//         }

//         $hashedPassword = password_hash(
//             $user['password'],
//             PASSWORD_DEFAULT
//         );

//         $update->execute([
//             'password' => $hashedPassword,
//             'id' => $user['id']
//         ]);

//         $count++;
//     }

//     echo "Password migration successful!<br>";
//     echo "Users updated: " . $count;

// } catch (PDOException $e) {

//     die("Migration failed. Check database connection.");

// }
