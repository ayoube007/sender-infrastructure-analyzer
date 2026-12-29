<?php
if (!isset($raw)) exit;
function card(string $title, array $r): void
{
    $status = $r['status'] ?? 'info';
    $labels = ['pass' => 'Pass', 'warn' => 'Review', 'fail' => 'Fix', 'info' => 'Info'];
    echo '<section class="card ' . h($status) . '">';
    echo '<header><h3>' . h($title) . '</h3><span class="badge">' . h($labels[$status] ?? 'Info') . '</span></header>';
    echo '<p class="sum">' . h($r['summary'] ?? '') . '</p>';
    if (!empty($r['detail'])) {
        echo '<pre>' . h($r['detail']) . '</pre>';
    }
    echo '</section>';
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sender Infrastructure Analyzer</title>
<style>
:root {
  --bg: #f4f6f8; --panel: #ffffff; --ink: #14202b; --mute: #5b6b7a; --line: #d9e0e6;
  --pass: #0f7b4f; --warn: #a36100; --fail: #b3261e; --info: #35566f; --accent: #0b5cad;
  --pass-bg: #e3f4ec; --warn-bg: #fbf0d9; --fail-bg: #fbe5e3; --info-bg: #e6eef4;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e151b; --panel: #16212a; --ink: #e6edf3; --mute: #93a4b3; --line: #263543;
    --pass: #4cc38a; --warn: #e3b04b; --fail: #ff7b72; --info: #8fb4d1; --accent: #6cb2f5;
    --pass-bg: #12301f; --warn-bg: #3a2c0e; --fail-bg: #3b1816; --info-bg: #1a2a36;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 880px; margin: 0 auto; padding: 40px 20px 64px; }
h1 { font-size: 1.9rem; margin: 0 0 6px; letter-spacing: -0.01em; }
.lede { color: var(--mute); margin: 0 0 24px; max-width: 60ch; }
form { display: flex; gap: 10px; flex-wrap: wrap; }
input[type=text] { flex: 1 1 260px; padding: 12px 14px; font: inherit; color: var(--ink); background: var(--panel); border: 1px solid var(--line); border-radius: 8px; }
button { padding: 12px 20px; font: inherit; font-weight: 600; color: #fff; background: var(--accent); border: 0; border-radius: 8px; cursor: pointer; }
@media (prefers-color-scheme: dark) { button { color: #0e151b; } }
input:focus-visible, button:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.error { margin-top: 16px; padding: 12px 14px; border-radius: 8px; background: var(--fail-bg); color: var(--fail); }
.score { display: flex; align-items: center; gap: 20px; margin: 32px 0 8px; padding: 20px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; }
.score .num { font-size: 3.2rem; font-weight: 700; line-height: 1; font-variant-numeric: tabular-nums; }
.score .meta { color: var(--mute); }
.score .meta strong { color: var(--ink); font-size: 1.15rem; }
details { margin: 0 0 20px; color: var(--mute); }
details pre { margin: 8px 0 0; }
.grid { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); }
@media (max-width: 520px) { .grid { grid-template-columns: 1fr; } }
.card { background: var(--panel); border: 1px solid var(--line); border-left-width: 5px; border-radius: 8px; padding: 14px 16px; min-width: 0; }
.card.pass { border-left-color: var(--pass); } .card.warn { border-left-color: var(--warn); }
.card.fail { border-left-color: var(--fail); } .card.info { border-left-color: var(--info); }
.card header { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.card h3 { margin: 0; font-size: 1rem; }
.badge { font-size: .8rem; font-weight: 600; padding: 2px 10px; border-radius: 99px; }
.pass .badge { color: var(--pass); background: var(--pass-bg); } .warn .badge { color: var(--warn); background: var(--warn-bg); }
.fail .badge { color: var(--fail); background: var(--fail-bg); } .info .badge { color: var(--info); background: var(--info-bg); }
.sum { margin: 6px 0 0; }
pre { margin: 8px 0 0; padding: 8px 10px; background: var(--bg); border-radius: 6px; font: .82rem/1.45 ui-monospace, Consolas, monospace; white-space: pre-wrap; word-break: break-all; color: var(--mute); }
.bl { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.bl span { font-size: .82rem; padding: 3px 9px; border-radius: 6px; background: var(--pass-bg); color: var(--pass); }
.bl span.listed { background: var(--fail-bg); color: var(--fail); font-weight: 600; }
.bl span.unknown { background: var(--info-bg); color: var(--info); }
footer { margin-top: 36px; color: var(--mute); font-size: .88rem; }
main { max-width: 1040px; }
.brand { color: var(--accent); font: bold .8rem monospace; letter-spacing: .12em; }
h1 { font-size: clamp(1.65rem, 5vw, 2.6rem); letter-spacing: -.04em; }
form, .score { background: #102e43; padding: 18px; border-radius: 16px; }
form input[type=text] { min-width: 0; }
button { background: #77ebcd; color: #102e43; }
.score .num { color: #77ebcd; }
.score .meta, .score .meta strong { color: white; overflow-wrap: anywhere; min-width: 0; }
nav, .note { color: var(--mute); font-size: .9rem; }
nav a { margin-left: 12px; font-weight: 700; color: var(--ink); }
.grid { grid-template-columns: repeat(auto-fit,minmax(min(100%,290px),1fr)); }
.card { border-radius: 12px; border-left-width: 3px; overflow-wrap: anywhere; }
@media(max-width:480px) { button { width: 100%; } main { padding: 22px 14px; } }
</style>
</head>
<body>
<main>
  <div class="brand">✉ &nbsp; MAIL DIAGNOSTICS</div>
  <h1>Sender Infrastructure Analyzer</h1>
  <p class="lede">Check mail policies for a domain or review reverse DNS and blocklists for a public IPv4 address.</p>

  <form method="get" action="">
    <input type="text" name="target" value="<?= h($raw) ?>" placeholder="example.com or public IPv4" aria-label="Domain or IP address" autocomplete="off" required>
    <button type="submit">Analyze</button>
  </form>

  <?php if ($error): ?>
    <div class="error" role="alert"><?= h($error) ?></div>
  <?php endif; ?>

  <?php if ($result): ?>
    <div class="score">
      <?php $query = '?target=' . rawurlencode($result['target']); ?>
      <div class="num"><?= (int) $result['score']['value'] ?></div>
      <div class="meta">
        <strong><?= h($result['score']['grade']) ?></strong><br>
        Configuration score for <?= h($result['target']) ?>
        <?php if (!empty($result['ip']) && $result['type'] === 'domain'): ?> (resolves to <?= h($result['ip']) ?>)<?php endif; ?>
      </div>
    </div>
    <nav aria-label="Report exports">Run again and export
      <a href="<?= h($query) ?>&amp;format=csv">CSV ↓</a>
      <a href="<?= h($query) ?>&amp;format=json">JSON ↗</a>
    </nav>
    <p class="note">Score covers completed checks only. A domain’s first A record may point to a web server. Check your sending IP separately.</p>
    <?php if ($result['score']['notes']): ?>
      <details><summary>How the score was calculated</summary><pre><?= h(implode("\n", $result['score']['notes'])) ?></pre></details>
    <?php endif; ?>

    <div class="grid">
      <?php
      if (isset($result['ptr']))   card('Reverse DNS (PTR)', $result['ptr']);
      if (isset($result['mx']))    card('MX records', $result['mx']);
      if (isset($result['spf']))   card('SPF', $result['spf']);
      if (isset($result['dkim']))  card('DKIM', $result['dkim']);
      if (isset($result['dmarc'])) card('DMARC', $result['dmarc']);
      if (isset($result['bimi'])) card('BIMI · default selector', $result['bimi']);
      if (isset($result['mta_sts'])) card('MTA-STS · DNS', $result['mta_sts']);
      if (isset($result['tls_rpt'])) card('TLS reporting · DNS', $result['tls_rpt']);
      if (isset($result['geo']))   card('Geolocation', $result['geo']);
      ?>
      <?php if (isset($result['dnsbl'])): $d = $result['dnsbl']; ?>
        <section class="card <?= h($d['status']) ?>" style="grid-column: 1 / -1">
          <header><h3>Blocklists (DNSBL)</h3><span class="badge"><?= $d['status'] === 'pass' ? 'Pass' : ($d['status'] === 'fail' ? 'Fix' : 'Review') ?></span></header>
          <p class="sum"><?= h($d['summary']) ?></p>
          <div class="bl">
            <?php foreach ($d['results'] as $b): ?>
              <span class="<?= h($b['state']) ?>"><?= h($b['name']) ?>: <?= $b['state'] === 'clean' ? 'clean' : ($b['state'] === 'listed' ? 'listed' : 'no answer') ?></span>
            <?php endforeach; ?>
          </div>
        </section>
      <?php endif; ?>
    </div>
    <footer>DKIM is checked on common selectors only. A "Review" result means the setup may still be fine, so check your own selector. Add <code>&amp;format=json</code> to the URL for raw JSON.</footer>
  <?php endif; ?>
</main>
</body>
</html>
