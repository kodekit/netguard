# Rule support

Unsupported rules are counted and shown on the Filters page. They are never applied in a changed form.

| Syntax | DNS | Browser |
| --- | --- | --- |
| `\|\|example.com^` | yes | yes |
| `0.0.0.0 example.com`, `example.com` (one name only) | yes | yes |
| `\|news.example.com^`, `@@\|news.example.com^` (this host only, not its subdomains) | yes | yes |
| `@@\|\|example.com^`, `$important`, `$badfilter` | yes | yes |
| Host wildcards: `\|\|ads*.example.com^` | yes | yes |
| URL patterns: `/banner/*/ad.js` | no | yes |
| `$script`, `$image`, `$third-party`, `$domain=` and similar | no | yes |
| `$subdocument`, `$document` | no | yes |
| `##.ad`, `example.com##.ad`, `#@#` | no | yes |
| `$generichide`, `$elemhide` | no | yes |
| Regular expressions, `$popup`, `$redirect`, `$csp`, `$removeparam` | no | no |
| `##+js()`, `:has-text()` and other procedural rules | no | no |

DNS order, highest first: allowlist and your allow rules, your block rules (a rule for the exact host wins over one for the domain), privacy options, `$important`, list exceptions, list blocks.

Browser order, highest first: main switch, allowlist, your allow rules, your block rules (a rule for the exact host wins over one for the domain), `$important`, list exceptions, list blocks.

Chromium accepts 30,000 dynamic rules per extension. NetGuard gives it only rules that DNS does not already apply, about 13,000 with the
default lists, and joins rules for whole domains. Hidden elements have no limit, because the browser gets only those that a page needs.
