# Credits and rule sources

Ransomware protection began with [Joas Schilling and the Nextcloud contributors](https://github.com/nextcloud/ransomware_protection/graphs/contributors).
Nebulas Software maintains this independent implementation. It is offered under the
[GNU Affero General Public License, version 3 or later](COPYING). Nextcloud is a trademark
of Nextcloud GmbH. This project does not imply endorsement by Nextcloud GmbH.

The files in `resources/` adapt the [original rule lists](https://github.com/nextcloud/ransomware_protection/tree/effe322e9789918d91653ff9d4fbddf7bb93647a/resources)
© 2017–2026 Joas Schilling and Nextcloud contributors, AGPL-3.0-or-later.
On 24 December 2026 Nebulas Software normalized casing, removed duplicates, corrected
pattern syntax, separated ambiguous names and added the following indicators.

| Advisory | Suffixes | Note names |
| --- | --- | --- |
| [Akira, AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) | `.akira`, `.powerranges` | `akira_readme.txt`, `fn.txt` (optional) |
| [Black Basta, AA24-131A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a) | `.basta` | `readme.txt` (optional) |
| [GandCrab v3](https://www.nomoreransom.org/uploads/GANDCRAB%20RANSOMWARE%20DECRYPTION%20TOOL%20%28002%29.pdf), [Nextcloud #36](https://github.com/nextcloud/ransomware_protection/pull/36) | `.crab` | `crab-decrypt.txt` |
| [Medusa, AA25-071A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a) | `.medusa` | `!!!read_me_medusa!!!.txt` |
| [Rhysida, AA23-319A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-319a) | `.rhysida` | — |

## Maintaining the lists

Review public advisories and false positives for each release. Include the source,
a representative file name and a benign near match in each change. Keep ambiguous
indicators in the optional lists. Prefer literal suffixes and exact names. Only
reviewed bundled rules starting with `^` or ending with `$` are regular expressions.
Avoid unbounded repetition inside repeated groups. The app never fetches a live feed.
