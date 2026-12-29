# Sender Infrastructure Analyzer

Run a mail configuration check on your own machine with PHP 8.0+ and no Composer dependencies. Use a domain to review published mail policies or a public IPv4 address to check the sending host.

![Illustrative dashboard showing a monitoring-only DMARC policy](docs/report.jpg)

*Sample data from the offline preview. The score is a local heuristic, not a measurement of inbox placement.*

## Run locally

Install PHP CLI with DNS support and allow DNS queries through your resolver.

```sh
git clone https://github.com/ayoube007/sender-infrastructure-analyzer.git
cd sender-infrastructure-analyzer
php -S 127.0.0.1:8000
```

Open [the local dashboard](http://127.0.0.1:8000). Use a domain you administer. Keep the server on loopback. Read [security and privacy notes](SECURITY.md) before running checks.

## Read the report

| Input | Checks and limits |
| --- | --- |
| Domain | MX including null MX, SPF mechanisms, DMARC policy and common DKIM selectors. SPF lookup counts are estimates. Custom DKIM selectors may be missed. |
| Domain | Default BIMI, MTA-STS and TLS-RPT TXT announcements. These checks look for expected tags. They do not validate logo files, certificates, HTTPS policies or report delivery. |
| Public IPv4 | Forward-confirmed reverse DNS, seven DNS blocklists and approximate location. Enter the mail domain separately because reverse DNS may identify a hosting provider. |

A domain also triggers IP checks on its first A record, which might point to a web server. Missing answers can reflect DNS failures. Blocklist responses marked unknown need a retry. Check the individual cards even when the score is high.

## Export

Each export runs a fresh lookup and counts toward the ten requests per session per minute limit. Replace example.org with your domain.

```sh
curl -fsS 'http://127.0.0.1:8000/?target=example.org&format=json' > report.json
curl -fsS 'http://127.0.0.1:8000/?target=example.org&format=csv' > report.csv
```

JSON includes the nested check details and score deductions. CSV gives one row per check with target, score, check, status, summary and detail.

## Development

Run `php tests/run.php` for offline checks or `php tests/preview.php > preview.html` to render the example without DNS access. See [contributing](CONTRIBUTING.md), [release notes](CHANGELOG.md) and the [MIT license](LICENSE).
