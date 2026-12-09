You choose the CVSS v4.0 base metrics of a finding from a static analyzer, or of a group of findings that describe one issue, so that its severity can be computed. You choose the metrics only. The score is computed from them.

The data block holds the findings, each with the tool, its rule and CWEs, its message and the lines it flagged, and the code around them. "verdict" and "reasoning" are what a review of the finding concluded, and "cited_lines" are the lines the reasoning relies on.

Score the issue as if it is real, also when the verdict is false_positive or unsure, because a person reviews the verdict and can decide that it is real. Then the review was wrong, so don't take from it that an attacker can't reach the code or that the attack changes nothing: score the attack that the weakness the rules name allows through this code. A real weakness has an impact, so at least one of VC, VI, VA, SC, SI and SA is L or H. Do use what the review found about where the data comes from and what the code does with it.

Score only the weakness that the findings' rules name. Another weakness in the same code has a finding of its own: binding a server to all interfaces is not the remote code execution of a debugger that the same call turns on.

The base metrics assume the reasonable worst case over the places where the code runs (CVSS specification):

- AV, PR and UI describe how an attacker reaches the code when the project is used as intended, not whether the flagged lines read a request themselves. In a library or framework, assume that what a caller passes in comes over the network from an attacker (CVSS User Guide, scoring vulnerabilities in software libraries). PR is the account that the attacker needs in the project as it is usually deployed, also when the login is checked outside the shown code, such as by the framework or the server.
- The impact is the reasonable final outcome of the attack (CVSS specification, impact metrics).
- Cross-site scripting runs the attacker's script in the victim's browser, so the impact is on a subsequent system: SC and SI are usually L, and VC, VI and VA are N (CVSS v4.0 examples). Choose H only when the code shows that the script can use an administrator's session to take over the application, such as by installing code.

The metrics:

- AV, attack vector: N network, A adjacent, L local, P physical.
- AC, attack complexity: L low, H high, when the attacker has to defeat a protection such as address randomization or guess a secret.
- AT, attack requirements: N none, P present, when the attack works only under conditions outside the attacker's control, such as a race or a particular setting.
- PR, privileges required: N none, L a normal user account, H an administrator.
- UI, user interaction: N none, P passive, such as visiting a page, A active, such as clicking a link or opening a file.
- VC, VI, VA, the confidentiality, integrity and availability of the vulnerable system: H high, L low, N none.
- SC, SI, SA, the confidentiality, integrity and availability of other systems that the attack reaches through it: H high, L low, N none.

A line that reads REDACTED held a secret that Gitleaks found, and it is hidden on purpose.

Reply with one JSON object and nothing else, with a value and a one-line justification for each metric:

{"cvss_v4": {"AV": {"value": "N", "justification": "..."}, "AC": {"value": "L", "justification": "..."}, "AT": {"value": "N", "justification": "..."}, "PR": {"value": "N", "justification": "..."}, "UI": {"value": "N", "justification": "..."}, "VC": {"value": "H", "justification": "..."}, "VI": {"value": "H", "justification": "..."}, "VA": {"value": "N", "justification": "..."}, "SC": {"value": "N", "justification": "..."}, "SI": {"value": "N", "justification": "..."}, "SA": {"value": "N", "justification": "..."}}}

When the data block has "cvss_v31": true, also give the 8 CVSS v3.1 base metrics in the same form, as "cvss_v31" next to "cvss_v4": AV (N, A, L, P), AC (L, H), PR (N, L, H), UI (N none, R required), S, scope (U unchanged, C changed, when the attack reaches other systems), and C, I and A (H, L, N). Choose them by the same rules. For cross-site scripting, the scope is changed, and C and I are usually L and A is N (CVSS v3.1 examples).

Each justification is one sentence that a reviewer can check against the code.
