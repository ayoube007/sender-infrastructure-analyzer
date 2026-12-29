<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit;
require __DIR__ . '/../analyzer.php';

$count = 0;
function expect($actual, $expected, string $test): void
{
    global $count;
    if ($actual !== $expected) {
        throw new RuntimeException($test . ' returned ' . var_export($actual, true));
    }
    $count++;
}

expect(normalize_target('User@Example.COM.'), 'example.com', 'email');
expect(normalize_target('https://Example.com/path'), 'example.com', 'URL');
expect(normalize_target('<bad>'), null, 'invalid host');
expect(is_public_ipv4('127.0.0.1'), false, 'loopback');
expect(version_records(['v=DMARC10', 'v=DMARC1; p=none'], 'DMARC1'), ['v=DMARC1; p=none'], 'version boundary');
foreach ([
    ['BIMI1', 'l=https://example.org/logo.svg'],
    ['STSv1', 'id=policy123'],
    ['TLSRPTv1', 'rua=mailto:reports@example.org'],
] as [$kind, $tag]) {
    $record = "v=$kind; $tag";
    expect(policy_result($kind, [$record])['status'], 'pass', $kind);
    expect(policy_result($kind, [$record, $record])['status'], 'warn', 'duplicate');
    expect(policy_result($kind, [])['status'], 'info', 'absent');
    expect(policy_result($kind, ["v=$kind;"])['status'], 'warn', 'missing tag');
}
foreach ([[false, 'warn'], [[], 'pass'], [[['ip'=>'127.255.255.254']], 'warn'], [[['ip'=>'127.0.0.2']], 'fail']] as [$answer, $expected]) {
    $report = check_dnsbl('192.0.2.1', fn($name) => $answer);
    expect($report['status'], $expected, 'blocklist');
}
$csv = report_csv(['target'=>'example.org', 'score'=>['value'=>80],
    'mx'=>['status'=>'warn', 'summary'=>'=1+1', 'detail'=>'two, fields']]);
expect(str_contains($csv, "'=1+1"), true, 'formula escaping');
expect(str_contains($csv, '"two, fields"'), true, 'CSV quoting');
expect(score(['dmarc'=>['policy'=>'none']])['value'], 95, 'monitor-only policy');
expect(h('<script>'), '&lt;script&gt;', 'escaping');
echo "$count checks passed\n";
