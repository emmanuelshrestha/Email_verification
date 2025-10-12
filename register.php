<?php
require 'db.php';
require 'src/Exception.php';
require 'src/PHPMailer.php';
require 'src/SMTP.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

// Development helpers (enable in dev only)
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
error_reporting(E_ALL);
ini_set('display_errors', 1);

$message = "";

// Only handle when form submitted
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // Trim + basic sanitization
    $name     = trim($_POST['name'] ?? '');
    $email    = trim($_POST['email'] ?? '');
    $password = trim($_POST['password'] ?? '');

    // prevent CR/LF in name/email (avoid injection)
    $name  = str_replace(["\r", "\n"], ['', ''], $name);
    $email = str_replace(["\r", "\n"], ['', ''], $email);

    // Basic validation
    if ($name === '' || $email === '' || $password === '') {
        $message = "<p style='color:red;'>All fields are required.</p>";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $message = "<p style='color:red;'>Invalid email format.</p>";
    } elseif (!PHPMailer::validateAddress($email)) {
        // PHPMailer has its own validator — extra safety
        $message = "<p style='color:red;'>Email address not valid (PHPMailer check).</p>";
    } else {
        // All good - proceed
        $hashed_password = password_hash($password, PASSWORD_DEFAULT);
        $token = bin2hex(random_bytes(16));

        // Check if email already exists (optional but recommended)
        $checkSql = "SELECT id FROM users WHERE email = ? LIMIT 1";
        if ($checkStmt = $conn->prepare($checkSql)) {
            $checkStmt->bind_param("s", $email);
            $checkStmt->execute();
            $checkStmt->store_result();
            if ($checkStmt->num_rows > 0) {
                $message = "<p style='color:red;'>Email already registered.</p>";
                $checkStmt->close();
            } else {
                $checkStmt->close();

                // Insert new user
                $sql = "INSERT INTO users (name, email, password, status, verification_token) VALUES (?, ?, ?, 'Not Verified', ?)";
                $stmt = $conn->prepare($sql);

                if ($stmt === false) {
                    $message = "<p style='color:red;'>Prepare failed: " . htmlspecialchars($conn->error) . "</p>";
                } else {
                    $stmt->bind_param("ssss", $name, $email, $hashed_password, $token);

                    if ($stmt->execute()) {
                        // Build verification link (use your real domain / https in production)
                        $verificationLink = "http://localhost/Email_verification/verify.php?token=" . $token;

                        // Send email via SMTP (Mailtrap used for dev)
                        $mail = new PHPMailer(true);
                        try {
                            $mail->isSMTP();
                            $mail->Host       = 'sandbox.smtp.mailtrap.io';
                            $mail->SMTPAuth   = true;
                            $mail->Username   = 'd8471596a17cd6'; // replace
                            $mail->Password   = 'e1dfe6b9cdf991'; // replace
                            $mail->Port       = 2525;
                            $mail->SMTPSecure = 'tls';

                            $mail->setFrom('no-reply@example.com', 'Your App'); // set a valid from
                            $mail->addAddress($email, $name);

                            $mail->isHTML(true);
                            $mail->Subject = 'Verify your email address';
                            $mail->Body    = "Hi " . htmlspecialchars($name) . ",<br><br>Please click the link below to verify your email:<br>
                                              <a href='" . htmlspecialchars($verificationLink) . "'>" . htmlspecialchars($verificationLink) . "</a>";

                            $mail->send();
                            $message = "<p style='color:green;'>User registered successfully! Please check your email to verify your account.</p>";
                        } catch (Exception $e) {
                            // Show PHPMailer-specific error (safe-escaped)
                            $message = "<p style='color:red;'>Email could not be sent. Mailer Error: " . htmlspecialchars($mail->ErrorInfo) . "</p>";
                        }
                    } else {
                        $message = "<p style='color:red;'>Execute failed: " . htmlspecialchars($stmt->error) . "</p>";
                    }

                    $stmt->close();
                }
            } // end email-exists else
        } else {
            $message = "<p style='color:red;'>Prepare failed: " . htmlspecialchars($conn->error) . "</p>";
        }
    }
} // end POST
?>

<!DOCTYPE html>
<html>
<head>
    <title>Register User</title>
    <link rel="stylesheet" href="style.css">
    <style>
        .error { color: red; font-size: 14px; }
        body { font-family: Arial, sans-serif; margin: 20px; }
    </style>
    <script>
        function validateForm() {
            let name     = document.forms["userForm"]["name"].value.trim();
            let email    = document.forms["userForm"]["email"].value.trim();
            let password = document.forms["userForm"]["password"].value.trim();
            let valid = true;

            document.getElementById("nameError").innerText = "";
            document.getElementById("emailError").innerText = "";
            document.getElementById("passwordError").innerText = "";

            if (name === "") {
                document.getElementById("nameError").innerText = "Name is required!";
                valid = false;
            }

            let emailPattern = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
            if (!emailPattern.test(email)) {
                document.getElementById("emailError").innerText = "Enter a valid email!";
                valid = false;
            }

            if (password.length < 6) {
                document.getElementById("passwordError").innerText = "Password must be at least 6 characters!";
                valid = false;
            }

            return valid;
        }
    </script>
</head>
<body>
    <h1>Register User</h1>
    <a href="index.php">Home</a> | <a href="read.php">View Users</a>
    <br><br>

    <?php if (!empty($message)) echo $message; ?>

    <form method="POST">
        <label>
            Name:
            <input type="text" name="name" required>
        </label>
        <br><br>

        <label>
            Email:
            <input type="email" name="email" required>
        </label>
        <br><br>

        <label>
            Password:
            <input type="password" name="password" required>
        </label>
        <br><br>

        <button type="submit">Register</button>
    </form>
</body>
</html>