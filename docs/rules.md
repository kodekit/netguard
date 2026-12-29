# Rule support

Unsupported rules are counted and shown on the Filters page. They are never applied in a changed form.

| Syntax | DNS | Chrome | Safari |
| --- | --- | --- | --- |
| `\|\|example.com^` | yes | yes | yes |
| `0.0.0.0 example.com`, `example.com` (one name only) | yes | yes | yes |
| `@@\|\|example.com^`, `$important`, `$badfilter` | yes | yes | yes |
| Host wildcards: `\|\|ads*.example.com^` | yes | yes | yes |
| URL patterns: `/banner/*/ad.js` | no | yes | yes |
| `$script`, `$image`, `$third-party`, `$domain=` and similar | no | yes | yes |
| `$subdocument`, `$document` | no | yes | yes |
| `$popup` | no | no | yes |
| `##.ad`, `example.com##.ad`, `#@#` | no | yes | yes |
| `$generichide`, `$elemhide` | no | yes | yes |
| Regular expressions, `$redirect`, `$csp`, `$removeparam` | no | no | no |
| `##+js()`, `:has-text()` and other procedural rules | no | no | no |
| `domain=` with both included and excluded sites | no | yes | no (WebKit limit) |

DNS order, highest first: allowlist and your allow rules, your block rules, privacy options, `$important`, list exceptions, list blocks.

Chrome order, highest first: main switch, allowlist, your allow rules, your block rules, `$important`, list exceptions, list blocks.

Chrome accepts 30,000 dynamic rules per extension. NetGuard gives it only rules that DNS does not already apply, about 13,000 with the
default lists, and joins rules for whole domains. Hidden elements have no limit, because Chrome gets only those that a page needs.

Safari accepts 150,000 rules for one content blocker. When lists exceed that, site-specific hiding rules are left out first,
and the Filters page shows how many.
