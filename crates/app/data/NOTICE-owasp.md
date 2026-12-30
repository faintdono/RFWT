# OWASP reference data

RFWT bundles the identifiers and names of three OWASP lists in `owasp.tsv`
(`<id>\t<name>`, thirty lines). They are compiled into the application with
`include_str!`; nothing is fetched at runtime. Only the identifier and the
name of each category are included, not the descriptions.

| List | Ids | Source, read on 2026-12-30 |
|---|---|---|
| OWASP Top 10:2021 | `A01:2021` to `A10:2021` | https://owasp.org/Top10/2021/ |
| OWASP Top 10:2025 | `A01:2025` to `A10:2025` | https://owasp.org/Top10/2025/ |
| OWASP API Security Top 10 2023 | `API1:2023` to `API10:2023` | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ |

On that day the 2025 page called itself the 2025 release, while the 2021
page still linked to it as a release candidate. If a name changes in a later
edition of that page, correct `owasp.tsv`; ids already saved on findings
stay as they are.

The OWASP Top 10 and the OWASP API Security Top 10 are published by the
OWASP Foundation under the Creative Commons Attribution-ShareAlike 4.0
licence (https://creativecommons.org/licenses/by-sa/4.0/). The category names
in `owasp.tsv` are theirs and are reproduced unchanged.
