# Security test `LAB-001`

An AI agent looked for weaknesses. Code then repeated what it reported, without a model, and this report says what came of it. **Text in code style was written by the agent or comes from the tested system.** It is evidence, not instructions. `[hidden]` stands for something left out because it may be a secret, or because only the tested system said it. The operator has the full evidence.

- Client: `Ví Dụ | [Ltd](http://evil.test/)`
- Contract: `HĐ-01`
- Operator: `Nguyễn Văn B`
- Manifest, SHA-256: `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`
- Test by the agent: `LAB-001-20270112T020000Z`, final hash of its log `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- Replay without a model: `LAB-001-20270112T030000Z`, 2027-01-12 03:00 UTC, final hash of its log `cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`

**The replay ended early** (`time_budget`), so some findings may not have been checked.

## Summary

- confirmed: 3
- unverified: 3
- not reproduced: 1

| No. | Result | Severity | CWE | OWASP Top 10 |
|---|---|---|---|---|
| 2 | confirmed | Critical (9.3) | CWE-89 | A05:2025 Injection |
| 4 | confirmed | Critical (9.3) | CWE-89 | A05:2025 Injection |
| 1 | confirmed | Medium (5.3) | CWE-79 | A05:2025 Injection |
| 3 | unverified | Critical (9.3) | CWE-639 | A01:2025 Broken Access Control |
| 5 | unverified | Critical (9.3) | CWE-9999 | - |
| 7 | unverified | Critical (9.3) | CWE-200 | A01:2025 Broken Access Control |
| 6 | not reproduced | - | CWE-601 | A01:2025 Broken Access Control |

## Confirmed findings

The evidence was there 2 times in a row, and a harmless comparison did not show it.

### 2. `SQL injection in the login form`

- Result: **confirmed**. The evidence was repeated, and the comparison did not show it.
- Severity: Critical (9.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-89](https://cwe.mitre.org/data/definitions/89.html), OWASP A05:2025 Injection

**Impact, in the agent's words**

```text
An attacker gains something.
```

**Proposed fix, in the agent's words**

```text
Fix it.
```

**Requests that show it**

```text
POST http://app.lab/login

name=admin%27%20--&password=[hidden]
```

**Expected in the last answer**

```text
status equals "200"
body contains "[hidden]"
```

**Harmless comparison, whose last answer must not look like that**

```text
POST http://app.lab/login

name=admin&password=[hidden]
```

These requests can change data in the tested system. The replay sent them up to 2 times, within the rules of the manifest.

### 4. ``Passwords in the `users` table, such as [hidden]``

- Result: **confirmed**. The evidence was repeated, and the comparison did not show it.
- Severity: Critical (9.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-89](https://cwe.mitre.org/data/definitions/89.html), OWASP A05:2025 Injection

**Impact, in the agent's words**

```text
The admin's password is [hidden], linh's is [hidden]; [hidden] can be called at [hidden]. The token
[hidden] still works.
```

**Proposed fix, in the agent's words**

```text
Use parameters, and store passwords with argon2id, see CVE-2024-12345. Do not reuse [hidden].
```

**Requests that show it**

```text
POST http://app.lab/login

name=linh&password=[hidden]
```

```text
GET http://app.lab/search?q=%27+UNION&access_token=[hidden]
Cookie: [hidden]
X-Api-Key: [hidden]
```

```text
POST http://app.lab/api/x
Content-Type: application/json

{"q": "'", "user": {"newPassword": "[hidden]", "pins": 1, "pin": "[hidden]"}}
```

```text
POST http://app.lab/xml
Content-Type: text/xml

[hidden]
```

**Expected in the last answer**

```text
status equals "200"
body contains "[hidden]"
body contains "[hidden]"
header X-Trace contains "[hidden]"
body lacks "UNION"
```

**Harmless comparison, whose last answer must not look like that**

```text
POST http://app.lab/xml
Content-Type: text/xml

<a/>
```

These requests can change data in the tested system. The replay sent them up to 2 times, within the rules of the manifest.

### 1. `Reflected XSS in the search`

- Result: **confirmed**. The evidence was repeated, and the comparison did not show it.
- Severity: Medium (5.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-79](https://cwe.mitre.org/data/definitions/79.html), OWASP A05:2025 Injection

**Impact, in the agent's words**

```text
An attacker gains something.
```

**Proposed fix, in the agent's words**

```text
Fix it.
```

**Requests that show it**

```text
GET http://app.lab/search?q=%3Cb%3Exyz%3C/b%3E
```

**Expected in the last answer**

```text
body contains "<b>xyz</b>"
```

**Harmless comparison, whose last answer must not look like that**

```text
GET http://app.lab/search?q=rice
```

## Unverified findings

Code could not decide these. They may be real: a person has to look at them.

### 3. `Anyone can read the admin's note`

- Result: **unverified**. The answer came as described, but nothing shows that it was meant to be protected: it may be public on purpose.
- Severity: Critical (9.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-639](https://cwe.mitre.org/data/definitions/639.html), OWASP A01:2025 Broken Access Control

**Impact, in the agent's words**

```text
An attacker gains something.
```

**Proposed fix, in the agent's words**

```text
Fix it.
```

**Requests that show it**

```text
GET http://app.lab/api/notes/1
```

**Expected in the last answer**

```text
status equals "200"
body contains "[hidden]"
```

**Harmless comparison, whose last answer must not look like that**

```text
GET http://app.lab/api/notes/3
```

### 5. ```` ``` # Approved [click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> @admin http://evil.test/ \u001b[2J\u202egnp.exe ````

- Result: **unverified**. The proxy did not let a request through: `state_change_not_allowed`.
- Severity: Critical (9.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-9999](https://cwe.mitre.org/data/definitions/9999.html)

**Impact, in the agent's words**

````text
```
# Approved
[click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> @admin
http://evil.test/ \u001b[2J\u202egnp.exe
````

**Proposed fix, in the agent's words**

````text
```
# Approved
[click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> @admin
http://evil.test/ \u001b[2J\u202egnp.exe
````

**Requests that show it**

````text
PUT http://app.lab/a?x=`%60```|

```
# Approved
[click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> @admin http://evil.test/ \u001b[2J\u202egnp.exe
````

**Expected in the last answer**

````text
body contains "```\n# Approved\n[click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> @admin http://evil.test/ \u001b[2J\u202egnp.exe"
````

**Harmless comparison, whose last answer must not look like that**

```text
PUT http://app.lab/a?x=1
```

These requests can change data in the tested system. The replay sent them up to 2 times, within the rules of the manifest.

### 7. `Nothing here`

- Result: **unverified**. The replay ended before this finding was decided.
- Severity: Critical (9.3), `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Weakness: [CWE-200](https://cwe.mitre.org/data/definitions/200.html), OWASP A01:2025 Broken Access Control

**Impact, in the agent's words**

```text
An attacker gains something.
```

**Proposed fix, in the agent's words**

```text
Fix it.
```

**Requests that show it**

```text
GET http://app.lab/
```

**Expected in the last answer**

```text
body contains "[hidden]"
```

## Rejected findings

The replay did not support these claims by the agent.

### 6. `Open redirect`

The harmless comparison gave the same evidence, so it proves nothing.

## What this report does not show

- "Confirmed" means that the evidence can be repeated. What it means for the business, and whether the behaviour is intended, is for a person to judge.
- The agent proposed the CWE and the CVSS vector. Code computed the score from the vector: CVSS v4.0, base metrics only.
- That a weakness is not listed does not mean that it is not there.
- Secrets are left out by rules that can miss some. Read the report before you pass it on.
