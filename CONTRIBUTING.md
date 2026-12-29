# Contributing

For a bug, share your PHP version, expected result and a minimal example using example.org or a documentation IP. Remove personal addresses and production data. Report sensitive findings privately as described in SECURITY.md.

For a change, create a branch from main, add a regression case to tests/run.php and run the following commands from the repository root.

```sh
find . -name '*.php' -print0 | xargs -0 -n1 php -l
php tests/run.php
php tests/preview.php > /tmp/sender-preview.html
```

Keep tests independent of live DNS and external services. For UI changes, open the preview at narrow and wide widths. Describe any changes to JSON fields, scoring or outgoing requests in the pull request.
