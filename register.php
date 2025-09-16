<?php
require 'db.php';

$message = "";

if ($_SERVER['REQUEST_METHOD'] == "POST") {
    $name     = trim($_POST['name']);
    $email    = trim($_POST['email']);
    $password = trim($_POST['password']);

    if (empty($name) || empty($email) || empty($password)) {
        $message = "<p style='color:red;'>All fields are required.</p>";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $message = "<p style='color:red;'>Invalid email format.</p>";
    } else {
        $hashed_password = password_hash($password, PASSWORD_DEFAULT);
        $token = bin2hex(random_bytes(16));

        $stmt = $conn->prepare("INSERT INTO users (name, email, password, status, verification_token) VALUES (?, ?, ?, 'Not Verified', ?)");
        $stmt->bind_param("ssss", $name, $email, $hashed_password, $token);

        if ($stmt->execute()) {
            $message = "<p style='color:green;'>User registered successfully!</p>";
            // Here you can call PHPMailer to send verification email
        } else {
            $message = "<p style='color:red;'>Error: " . $stmt->error . "</p>";
        }
    }
}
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

    <form name="userForm" method="POST" onsubmit="return validateForm()">
        <label>
            Name:
            <input type="text" name="name" required>
        </label>
        <br>
        <span id="nameError" class="error"></span>
        <br><br>

        <label>
            Email:
            <input type="email" name="email" required>
        </label>
        <br>
        <span id="emailError" class="error"></span>
        <br><br>

        <label>
            Password:
            <input type="password" name="password" required>
        </label>
        <br>
        <span id="passwordError" class="error"></span>
        <br><br>

        <button type="submit">Register</button>
    </form>
</body>
</html>
