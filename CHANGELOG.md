# Release notes

## Unreleased

- Add basic BIMI, MTA-STS and TLS-RPT DNS announcements, CSV export and dashboard export links.
- Show inconclusive blocklist responses for resolver errors and recognize null MX.
- Distinguish duplicate DMARC records and avoid matching unrelated SPF versions.
- Change IP reports to omit inferred domains and their policy checks. Clients relying on derived_domain should submit a separate domain query.
- Split the application into index.php, analyzer.php and dashboard.php. Deploy all three files together.
- Add offline tests and an example dashboard.
