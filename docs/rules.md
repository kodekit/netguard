# Rule support

Unsupported rules are counted and shown on the Filters page. They are never applied in a changed form.

| Syntax | DNS | Safari |
| --- | --- | --- |
| `\|\|example.com^` | yes | yes |
| `0.0.0.0 example.com`, `example.com` (one name only) | yes | yes |
| `@@\|\|example.com^`, `$important`, `$badfilter` | yes | yes |
| Host wildcards: `\|\|ads*.example.com^` | yes | yes |
| URL patterns: `/banner/*/ad.js` | no | yes |
| `$script`, `$image`, `$third-party`, `$domain=` and similar | no | yes |
| `$popup`, `$subdocument`, `$document` | no | yes |
| `##.ad`, `example.com##.ad`, `#@#` | no | yes |
| `$generichide`, `$elemhide` | no | yes |
| Regular expressions, `$redirect`, `$csp`, `$removeparam` | no | no |
| `##+js()`, `:has-text()` and other procedural rules | no | no |
| `domain=` with both included and excluded sites | no | no (WebKit limit) |

DNS order, highest first: allowlist and your allow rules, your block rules, privacy options, `$important`, list exceptions, list blocks.

Safari accepts 150,000 rules for one content blocker. When lists exceed that, site-specific hiding rules are left out first,
and the Filters page shows how many.
