<?php
if (PHP_SAPI !== 'cli') exit;
require __DIR__ . '/../analyzer.php';
$raw = 'example.org';
$error = null;
$result = [
    'target' => $raw, 'type' => 'domain',
    'mx' => ['status'=>'pass', 'summary'=>'1 MX record', 'detail'=>'10 mx.example.org'],
    'spf' => ['status'=>'pass', 'summary'=>'SPF found, strict (-all)', 'detail'=>'v=spf1 mx -all'],
    'dkim' => ['status'=>'pass', 'summary'=>'1 DKIM selector found', 'detail'=>'default: v=DKIM1; p=…'],
    'dmarc' => ['status'=>'warn', 'summary'=>'DMARC policy: none', 'policy'=>'none', 'detail'=>'v=DMARC1; p=none'],
    'bimi' => policy_result('BIMI1', []),
    'mta_sts' => policy_result('STSv1', ['v=STSv1; id=20261101']),
    'tls_rpt' => policy_result('TLSRPTv1', ['v=TLSRPTv1; rua=mailto:tls@example.org']),
];
$result['score'] = score($result);
require __DIR__ . '/../dashboard.php';
