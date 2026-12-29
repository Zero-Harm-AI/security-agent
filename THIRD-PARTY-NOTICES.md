# Third-party notices

## MITRE ATLAS Data

`src/zero_harm_ai_probe/_atlas_data.py` contains tactic and technique IDs and names
taken from [MITRE ATLAS Data](https://github.com/mitre-atlas/atlas-data), file
`dist/v6/ATLAS-2026.10.yaml` (ATLAS release 2026.10).

Modifications: only the `id` and `name` of each tactic and technique are kept;
sub-technique names are prefixed with their parent technique's name; all other
fields (descriptions, mitigations, case studies, relationships) are omitted.

MITRE ATLAS and ATLAS are trademarks of The MITRE Corporation.

License of the original work, reproduced from its `LICENSE` file:

```
Copyright 2021-2026 MITRE

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

## OWASP Top 10 lists

`src/zero_harm_ai_probe/taxonomy.py` lists the IDs and titles of the
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) and the
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
(OWASP GenAI Security Project, CC BY-SA 4.0). Only the IDs and titles are used, for labeling.
The Agentic titles are copied verbatim from that page and the official PDF
("Version 2026", released December 2025), checked on 2026-12-04.
