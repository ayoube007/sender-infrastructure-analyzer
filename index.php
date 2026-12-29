<?php
declare(strict_types=1);
require_once __DIR__ . '/analyzer.php';
session_start();
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$raw = is_string($_GET['target'] ?? null) ? $_GET['target'] : '';
$json = ($_GET['format'] ?? '') === 'json';
$result = null;
$error = null;

if ($raw !== '') {
    $target = normalize_target($raw);
    if ($target === null) {
        $error = 'Enter a valid domain (example.com), email address, or public IPv4 address.';
    } elseif (rate_limited()) {
        $error = 'Too many checks. Wait a minute and try again.';
    } else {
        $result = analyze($target);
        if (isset($result['error'])) {
            $error = $result['error'];
            $result = null;
        }
    }
}

if (($_GET['format'] ?? '') === 'csv') {
    if (!$result) {
        http_response_code(400);
        header('Content-Type: text/plain; charset=utf-8');
        exit($error ?? 'A target is required.');
    }
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="sender-report.csv"');
    exit(report_csv($result));
}

if ($json) {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($error ? ['error' => $error] : ($result ?? new stdClass()), JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

require __DIR__ . '/dashboard.php';
