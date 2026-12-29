<?php
/**
 * Sender Infrastructure Analyzer
 * Checks PTR, MX, SPF, DKIM, DMARC, DNSBL, geolocation and gives a reputation score.
 * Requires PHP 8.0+. Run locally with: php -S localhost:8000
 * License: MIT
 */

declare(strict_types=1);



// ---------- Configuration ----------
const DNSBLS = [
    'zen.spamhaus.org'         => 'Spamhaus ZEN',
    'bl.spamcop.net'           => 'SpamCop',
    'b.barracudacentral.org'   => 'Barracuda',
    'psbl.surriel.com'         => 'PSBL',
    'dnsbl-1.uceprotect.net'   => 'UCEPROTECT L1',
    'all.s5h.net'              => 'S5H',
    'dnsbl.dronebl.org'        => 'DroneBL',
];

const DKIM_SELECTORS = [
    'default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2',
    'mail', 'dkim', 'smtp', 'mandrill', 'mxvault', 'everlytickey1', 'sendgrid', 'zoho',
];

const RATE_LIMIT = 10;      // analyses allowed
const RATE_WINDOW = 60;     // per this many seconds

// ---------- Helpers ----------
function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function normalize_target(string $raw): ?string
{
    $t = strtolower(trim($raw));
    $t = preg_replace('#^[a-z]+://#', '', $t);      // strip scheme
    $t = preg_replace('#[/?\#].*$#', '', $t);       // strip path/query
    if (str_contains($t, '@')) {                    // email -> domain
        $t = substr($t, strrpos($t, '@') + 1);
    }
    $t = rtrim($t, '.');
    if ($t === '' || strlen($t) > 253) {
        return null;
    }
    if (filter_var($t, FILTER_VALIDATE_IP)) {
        return $t;
    }
    if (preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $t)) {
        return $t;
    }
    return null;
}

function is_public_ipv4(string $ip): bool
{
    return (bool) filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    );
}

function dns(string $name, int $type): array
{
    $r = @dns_get_record($name, $type);
    return is_array($r) ? $r : [];
}

function txt_records(string $name): array
{
    $out = [];
    foreach (dns($name, DNS_TXT) as $rec) {
        $out[] = $rec['txt'] ?? implode('', $rec['entries'] ?? []);
    }
    return $out;
}

function rate_limited(): bool
{
    $now = time();
    $hits = array_filter($_SESSION['hits'] ?? [], fn($t) => $t > $now - RATE_WINDOW);
    if (count($hits) >= RATE_LIMIT) {
        $_SESSION['hits'] = $hits;
        return true;
    }
    $hits[] = $now;
    $_SESSION['hits'] = $hits;
    return false;
}

// ---------- Checks ----------
function check_ptr(string $ip): array
{
    $rev = implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa';
    $names = array_map(fn($r) => rtrim($r['target'] ?? '', '.'), dns($rev, DNS_PTR));
    if (!$names) {
        return ['status' => 'fail', 'summary' => 'No PTR record', 'detail' => 'Add reverse DNS for this IP at your provider.', 'names' => []];
    }
    $confirmed = false;
    foreach ($names as $n) {
        foreach (dns($n, DNS_A) as $a) {
            if (($a['ip'] ?? '') === $ip) {
                $confirmed = true;
            }
        }
    }
    return [
        'status'  => $confirmed ? 'pass' : 'warn',
        'summary' => $confirmed ? 'PTR matches forward DNS' : 'PTR does not resolve back to this IP',
        'detail'  => implode(', ', $names),
        'names'   => $names,
    ];
}

function check_mx(string $domain): array
{
    $mx = dns($domain, DNS_MX);
    usort($mx, fn($a, $b) => ($a['pri'] ?? 0) <=> ($b['pri'] ?? 0));
    if (!$mx) {
        return ['status' => 'warn', 'summary' => 'No explicit MX records', 'detail' => 'Mail may fall back to the domain address.', 'hosts' => []];
    }
    if (count($mx) === 1 && ($mx[0]['pri'] ?? null) === 0 && rtrim($mx[0]['target'] ?? '.', '.') === '') {
        return ['status' => 'info', 'summary' => 'Null MX', 'detail' => 'This domain explicitly declines incoming mail.', 'hosts' => []];
    }
    $hosts = array_map(fn($r) => ($r['pri'] ?? 0) . ' ' . rtrim($r['target'] ?? '', '.'), $mx);
    return ['status' => 'pass', 'summary' => count($mx) . ' MX record(s)', 'detail' => implode("\n", $hosts), 'hosts' => $hosts];
}

function check_spf(string $domain): array
{
    $spf = array_values(array_filter(txt_records($domain), fn($t) => preg_match('/^v=spf1(?: |$)/i', $t)));
    if (!$spf) {
        return ['status' => 'fail', 'summary' => 'No SPF record', 'detail' => 'Publish a TXT record starting with v=spf1.', 'flag' => 'missing'];
    }
    if (count($spf) > 1) {
        return ['status' => 'fail', 'summary' => 'Multiple SPF records', 'detail' => implode("\n", $spf), 'flag' => 'multiple'];
    }
    $rec = $spf[0];
    preg_match_all('/(?:^|\s)[+\-~?]?(include:|a\b|mx\b|ptr\b|exists:|redirect=)/i', $rec, $m);
    $lookups = count($m[0]);
    $flag = 'ok';
    $status = 'pass';
    $summary = 'SPF found';
    if (preg_match('/\s\+all\b/i', $rec) || preg_match('/\sall\b/i', $rec)) {
        $status = 'fail'; $flag = 'open'; $summary = 'SPF allows any sender (+all)';
    } elseif (preg_match('/\s\?all\b/i', $rec)) {
        $status = 'warn'; $flag = 'neutral'; $summary = 'SPF is neutral (?all)';
    } elseif (preg_match('/\s~all\b/i', $rec)) {
        $status = 'pass'; $flag = 'soft'; $summary = 'SPF found, softfail (~all)';
    } elseif (!preg_match('/\s-all\b|redirect=/i', $rec)) {
        $status = 'warn'; $flag = 'noall'; $summary = 'SPF has no "all" mechanism';
    } else {
        $summary = 'SPF found, strict (-all)';
    }
    if ($lookups > 10) {
        $status = 'fail'; $flag = 'lookups'; $summary .= ", but $lookups lookups (limit is 10)";
    }
    return ['status' => $status, 'summary' => $summary, 'detail' => $rec, 'flag' => $flag, 'lookups' => $lookups];
}

function check_dkim(string $domain): array
{
    $found = [];
    foreach (DKIM_SELECTORS as $sel) {
        foreach (txt_records("$sel._domainkey.$domain") as $t) {
            if (preg_match('/(?:^|;)\s*p\s*=\s*[A-Za-z0-9+\\/]/', $t)) {
                $found[$sel] = substr($t, 0, 90) . (strlen($t) > 90 ? '…' : '');
                break;
            }
        }
    }
    if (!$found) {
        return [
            'status' => 'warn',
            'summary' => 'No DKIM key found on common selectors',
            'detail' => 'Checked: ' . implode(', ', DKIM_SELECTORS) . '. Your selector may be custom.',
            'found' => [],
        ];
    }
    $lines = [];
    foreach ($found as $sel => $v) {
        $lines[] = "$sel: $v";
    }
    return ['status' => 'pass', 'summary' => count($found) . ' DKIM selector(s) found', 'detail' => implode("\n", $lines), 'found' => $found];
}

function check_dmarc(string $domain): array
{
    $records = version_records(txt_records("_dmarc.$domain"), 'DMARC1');
    if (count($records) !== 1) {
        return ['status' => 'fail', 'summary' => $records ? 'Multiple DMARC records' : 'No DMARC record',
            'detail' => 'Publish one policy at _dmarc.' . $domain, 'policy' => null];
    }
    $rec = $records[0];
    $policy = preg_match('/;\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)/i', $rec, $m) ? strtolower($m[1]) : null;
    $status = $policy === 'none' || $policy === null ? 'warn' : 'pass';
    $summary = $policy ? "DMARC policy: $policy" : 'DMARC record has no valid policy';
    if ($policy !== null && !preg_match('/\brua=/i', $rec)) {
        $summary .= ' (no reporting address)';
    }
    return ['status' => $status, 'summary' => $summary, 'detail' => $rec, 'policy' => $policy];
}

function version_records(array $records, string $version): array
{
    return array_values(array_filter($records, static function ($txt) use ($version) {
        return strcasecmp(trim(explode(';', $txt, 2)[0]), 'v=' . $version) === 0;
    }));
}

// Only inspect the DNS advertisement. Never fetch URLs supplied in TXT records.
function policy_result(string $kind, array $txt): array
{
    $rules = [
        'BIMI1' => '/;\s*l=https:\/\/[^;\s]+\s*(?:;|$)/i',
        'STSv1' => '/;\s*id=[A-Za-z0-9]{1,32}\s*(?:;|$)/',
        'TLSRPTv1' => '/;\s*rua=(?:mailto:|https:\/\/)[^;\s]+/i',
    ];
    $records = version_records($txt, $kind);
    if (!$records) {
        return ['status' => 'info', 'summary' => 'No matching TXT record found', 'detail' => 'Optional DNS announcement'];
    }
    $ok = count($records) === 1 && preg_match($rules[$kind], $records[0]);
    return ['status' => $ok ? 'pass' : 'warn',
        'summary' => $ok ? 'DNS announcement found' : 'Review duplicate or incomplete TXT records',
        'detail' => implode("\n", $records)];
}

function check_dnsbl(string $ip, ?callable $lookup = null): array
{
    $rev = implode('.', array_reverse(explode('.', $ip)));
    $results = [];
    $lookup ??= static fn($host) => @dns_get_record($host, DNS_A);
    $listed = 0;
    $unknown = 0;
    foreach (DNSBLS as $zone => $label) {
        $a = $lookup("$rev.$zone");
        if ($a === []) {
            $results[] = ['name' => $label, 'state' => 'clean'];
            continue;
        }
        $code = $a[0]['ip'] ?? '';
        // Spamhaus and others answer 127.255.255.x when the resolver itself is blocked.
        if (!str_starts_with($code, '127.') || str_starts_with($code, '127.255.255.')) {
            $unknown++;
            $results[] = ['name' => $label, 'state' => 'unknown'];
            continue;
        }
        $listed++;
        $results[] = ['name' => $label, 'state' => 'listed', 'code' => $code];
    }
    return [
        'status'  => $listed === 0 ? ($unknown ? 'warn' : 'pass') : ($listed >= 2 ? 'fail' : 'warn'),
        'summary' => $listed === 0 ? ($unknown ? "$unknown inconclusive lookup(s)" : "No listings returned") : "Listed on $listed blocklist(s)",
        'listed'  => $listed,
        'results' => $results,
    ];
}

function check_geo(string $ip): array
{
    $ctx = stream_context_create(['http' => ['timeout' => 4, 'ignore_errors' => true]]);
    $raw = @file_get_contents('https://ipwho.is/' . rawurlencode($ip), false, $ctx);
    $j = $raw ? json_decode($raw, true) : null;
    if (!is_array($j) || empty($j['success'])) {
        return ['status' => 'info', 'summary' => 'Geolocation unavailable', 'detail' => ''];
    }
    $place = implode(', ', array_filter([$j['city'] ?? '', $j['region'] ?? '', $j['country'] ?? '']));
    $org = $j['connection']['org'] ?? ($j['connection']['isp'] ?? '');
    return [
        'status'  => 'info',
        'summary' => $place ?: 'Unknown location',
        'detail'  => trim(($org ? "Network: $org" : '') . (isset($j['connection']['asn']) ? " (AS{$j['connection']['asn']})" : '')),
    ];
}

function score(array $r): array
{
    $s = 100;
    $notes = [];
    $deduct = function (int $n, string $why) use (&$s, &$notes) {
        $s -= $n;
        $notes[] = "-$n  $why";
    };
    if (isset($r['ptr'])) {
        if ($r['ptr']['status'] === 'fail') $deduct(10, 'No PTR record');
        if ($r['ptr']['status'] === 'warn') $deduct(5, 'PTR does not match forward DNS');
    }
    if (isset($r['mx']) && $r['mx']['status'] === 'fail') $deduct(10, 'No MX records');
    if (isset($r['spf'])) {
        $f = $r['spf']['flag'] ?? '';
        $map = ['missing' => 20, 'multiple' => 15, 'open' => 20, 'lookups' => 10, 'neutral' => 8, 'noall' => 5, 'soft' => 2];
        if (isset($map[$f])) $deduct($map[$f], 'SPF: ' . $r['spf']['summary']);
    }
    if (isset($r['dkim']) && $r['dkim']['status'] !== 'pass') $deduct(5, 'No DKIM found on common selectors');
    if (isset($r['dmarc'])) {
        if ($r['dmarc']['policy'] === null) $deduct(15, 'No valid DMARC policy');
        elseif ($r['dmarc']['policy'] === 'none') $deduct(5, 'DMARC policy is none');
    }
    if (isset($r['dnsbl']) && $r['dnsbl']['listed'] > 0) {
        $deduct(min(45, 20 * $r['dnsbl']['listed']), 'Blocklist listings: ' . $r['dnsbl']['listed']);
    }
    $s = max(0, min(100, $s));
    $grade = $s >= 90 ? 'Excellent' : ($s >= 75 ? 'Good' : ($s >= 55 ? 'Needs work' : 'Poor'));
    return ['value' => $s, 'grade' => $grade, 'notes' => $notes];
}

function analyze(string $target): array
{
    $isIp = (bool) filter_var($target, FILTER_VALIDATE_IP);
    $out = ['target' => $target, 'type' => $isIp ? 'ip' : 'domain'];
    $domain = $isIp ? null : $target;
    $ip = null;

    if ($isIp) {
        $ip = $target;
    } else {
        $a = dns($domain, DNS_A);
        $ip = $a[0]['ip'] ?? null;
    }

    if ($ip !== null && !is_public_ipv4($ip)) {
        $out['error'] = 'Only public IPv4 addresses can be analyzed.';
        return $out;
    }

    $out['ip'] = $ip;
    if ($ip) {
        $out['ptr'] = check_ptr($ip);
        $out['dnsbl'] = check_dnsbl($ip);
        $out['geo'] = check_geo($ip);
    }
    if ($domain) {
        $out['bimi'] = policy_result('BIMI1', txt_records("default._bimi.$domain"));
        $out['mta_sts'] = policy_result('STSv1', txt_records("_mta-sts.$domain"));
        $out['tls_rpt'] = policy_result('TLSRPTv1', txt_records("_smtp._tls.$domain"));
        $out['mx'] = check_mx($domain);
        $out['spf'] = check_spf($domain);
        $out['dkim'] = check_dkim($domain);
        $out['dmarc'] = check_dmarc($domain);
    }
    $out['score'] = score($out);
    return $out;
}

function report_csv(array $report): string
{
    $stream = fopen('php://temp', 'w+');
    fputcsv($stream, ['target', 'score', 'check', 'status', 'summary', 'detail'], ',', '"', '');
    foreach ($report as $name => $check) {
        if (!is_array($check) || !isset($check['status'])) continue;
        $detail = $check['detail'] ?? '';
        if ($name === 'dnsbl') {
            $detail = implode('; ', array_map(fn($row) => $row['name'] . ' ' . $row['state'], $check['results']));
        }
        $row = [$report['target'], $report['score']['value'], $name, $check['status'], $check['summary'], $detail];
        foreach ($row as $i => $value) {
            if (preg_match('/^\s*[=+@-]|^[\r\n\t]/', (string) $value)) {
                $row[$i] = "'" . $value;
            }
        }
        fputcsv($stream, $row, ',', '"', '');
    }
    rewind($stream);
    $csv = stream_get_contents($stream);
    fclose($stream);
    return $csv;
}
