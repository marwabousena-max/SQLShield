
USE sqlshield;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(100) NOT NULL,
    password VARCHAR(100) NOT NULL
);

INSERT INTO users (username, email, password)
VALUES
('admin', 'admin@example.com', 'admin123'),
('user01', 'user01@example.com', 'pass01'),
('user02', 'user02@example.com', 'pass02'),
('user03', 'user03@example.com', 'pass03'),
('user04', 'user04@example.com', 'pass04'),
('user05', 'user05@example.com', 'pass05'),
('user06', 'user06@example.com', 'pass06'),
('user07', 'user07@example.com', 'pass07'),
('user08', 'user08@example.com', 'pass08'),
('user09', 'user09@example.com', 'pass09'),
('user10', 'user10@example.com', 'pass10'),
('user11', 'user11@example.com', 'pass11'),
('user12', 'user12@example.com', 'pass12'),
('user13', 'user13@example.com', 'pass13'),
('user14', 'user14@example.com', 'pass14'),
('user15', 'user15@example.com', 'pass15'),
('user16', 'user16@example.com', 'pass16'),
('user17', 'user17@example.com', 'pass17'),
('user18', 'user18@example.com', 'pass18'),
('user19', 'user19@example.com', 'pass19'),
('user20', 'user20@example.com', 'pass20'),
('user21', 'user21@example.com', 'pass21'),
('user22', 'user22@example.com', 'pass22'),
('user23', 'user23@example.com', 'pass23'),
('user24', 'user24@example.com', 'pass24'),
('user25', 'user25@example.com', 'pass25'),
('user26', 'user26@example.com', 'pass26'),
('user27', 'user27@example.com', 'pass27'),
('user28', 'user28@example.com', 'pass28'),
('user29', 'user29@example.com', 'pass29'),
('user30', 'user30@example.com', 'pass30'),
('user31', 'user31@example.com', 'pass31'),
('user32', 'user32@example.com', 'pass32'),
('user33', 'user33@example.com', 'pass33'),
('user34', 'user34@example.com', 'pass34'),
('user35', 'user35@example.com', 'pass35'),
('user36', 'user36@example.com', 'pass36'),
('user37', 'user37@example.com', 'pass37'),
('user38', 'user38@example.com', 'pass38'),
('user39', 'user39@example.com', 'pass39'),
('user40', 'user40@example.com', 'pass40'),
('user41', 'user41@example.com', 'pass41'),
('user42', 'user42@example.com', 'pass42'),
('user43', 'user43@example.com', 'pass43'),
('user44', 'user44@example.com', 'pass44'),
('user45', 'user45@example.com', 'pass45'),
('user46', 'user46@example.com', 'pass46'),
('user47', 'user47@example.com', 'pass47'),
('user48', 'user48@example.com', 'pass48'),
('user49', 'user49@example.com', 'pass49');

CREATE USER IF NOT EXISTS 'secureuser'@'%' IDENTIFIED BY 'securepass';
GRANT SELECT ON sqlshield.users TO 'secureuser'@'%';
FLUSH PRIVILEGES;
