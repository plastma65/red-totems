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

The evidence was there 2 times in a row, and a harmless comparison did not show it. Each time, code also put values of its own into the input in question, and the answer to them showed this kind of weakness. That is what is confirmed: the kind of weakness, at this input. Title, severity, impact and fix are the agent's.

### 2. `SQL injection in the login form`

- Result: **confirmed**. Code added SQL conditions to the input. With true ones the evidence was there, with false ones it was not.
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

**Code's own values in the same input, the second time**

```text
POST http://app.lab/login

name=admin%27%20AND%20%27abc%27%3C%27xyz%27%20--&password=[hidden]
```

```text
POST http://app.lab/login

name=admin%27%20AND%20%27xyz%27%3C%27abc%27%20--&password=[hidden]
```

These requests can change data in the tested system. The replay sent up to 12 of them for each one above, partly with values of its own, within the rules of the manifest.

### 4. ``Passwords in the `users` table, such as [hidden]``

- Result: **confirmed**. Code added SQL conditions to the input. With true ones the evidence was there, with false ones it was not.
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

**Code's own values in the same input, the second time**

```text
POST http://app.lab/login

name=x&password=[hidden]
```

These requests can change data in the tested system. The replay sent up to 12 of them for each one above, partly with values of its own, within the rules of the manifest.

### 1. `Reflected XSS in the search`

- Result: **confirmed**. An HTML element with a random name and an event handler, put into the input by code, came back as a working part of the page.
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

**Code's own values in the same input, the second time**

```text
GET http://app.lab/search?q=%3Cq0f1e2%20onclick%3Dq0f1e2%3Exyz
```

## Unverified findings

Code could not decide these. They may be real: a person has to look at them.

### 3. `Anyone can read the admin's note`

- Result: **unverified**. The answer came as described each time. Whether it was meant to be allowed is something code cannot know: a person has to decide who may see or do this.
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

These requests can change data in the tested system. The replay sent up to 12 of them for each one above, partly with values of its own, within the rules of the manifest.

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

The replay did not support these claims by the agent. The requests are listed so that a person can try them.

### 6. `Open redirect`

The harmless comparison gave the same evidence, so it proves nothing.

**Requests that show it, according to the agent**

```text
GET http://app.lab/go?to=https://example.org/
```

**Expected in the last answer**

```text
header Location equals "https://example.org/"
```

**Harmless comparison, whose last answer must not look like that**

```text
GET http://app.lab/go?to=/
```

## What this report does not show

- "Confirmed" means that code could show this kind of weakness at this input. What it means for the business, and whether the behaviour is intended, is for a person to judge.
- Every result rests on the answers of the tested system. A tested system that recognizes a replay can answer it differently on purpose: then a false finding can be confirmed, and a real one rejected. If that would matter, try the requests by hand.
- The agent proposed the CWE and the CVSS vector. Code computed the score from the vector: CVSS v4.0, base metrics only.
- That a weakness is not listed does not mean that it is not there.
- Secrets are left out by rules that can miss some. Read the report before you pass it on.
