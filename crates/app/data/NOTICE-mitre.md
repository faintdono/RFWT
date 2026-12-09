# MITRE reference data

RFWT bundles two compact reference lists (identifier, name and, for ATT&CK,
tactic). They are compiled into the application with `include_str!`; nothing
is fetched at runtime. Files:

- `cwe.tsv`: `<number>\t<name>`
- `attack.tsv`: `<technique id>\t<name>\t<comma separated tactics>`

The terms below require that any copy reproduces MITRE's copyright
designation and the license. This file is that reproduction.

## MITRE CWE

- Source: https://cwe.mitre.org/data/csv/1000.csv.zip (Research Concepts
  view, CWE List Version 5.0, file dated 2026-10-29). Fetched 2026-12-09.
- Reduced to the CWE ID and Name columns; entries with a deprecated status
  are omitted (956 entries).
- Terms of use: https://cwe.mitre.org/about/termsofuse.html

License, as published in the CWE Terms of Use:

> CWE™ is free to use by any organization or individual for any research,
> development, and/or commercial purposes, per these CWE Terms of Use.
> Accordingly, The MITRE Corporation hereby grants you a non-exclusive,
> royalty-free license to use CWE for research, development, and commercial
> purposes. Any copy you make for such purposes is authorized on the
> condition that you reproduce MITRE's copyright designation and this
> license in any such copy. CWE is a trademark of The MITRE Corporation.
> Please contact cwe@mitre.org if you require further clarification on this
> issue.

Copyright designation, as published on the CWE site:

> Copyright © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the
> CWE logo are trademarks of The MITRE Corporation.

The CWE information is provided "as is" without warranty of any kind, and
MITRE disclaims liability arising from its use; see the full Terms of Use at
the URL above.

## MITRE ATT&CK

- Source: https://github.com/mitre-attack/attack-stix-data, file
  `enterprise-attack/enterprise-attack.json` (Enterprise ATT&CK, collection
  version 20.1, modified 2026-11-05). Fetched 2026-12-09.
- Reduced to technique and sub-technique ID, name and tactic short names;
  revoked and deprecated techniques are omitted (706 entries).
- Terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

License, as published in the ATT&CK Terms of Use:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
> royalty-free license to use ATT&CK® for research, development, and
> commercial purposes. Any copy you make for such purposes is authorized
> provided that you reproduce MITRE's copyright designation and this license
> in any such copy.

Copyright designation, as the terms give it:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with
> the permission of The MITRE Corporation.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. MITRE does
not claim that ATT&CK enumerates all possibilities for the types of actions
and behaviors it documents; see the disclaimers in the terms above.
