<?php
// Login throttling keyed by client IP
$ip = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0];
$key = 'login_attempts_' . $ip;
