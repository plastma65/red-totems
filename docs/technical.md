# Technical document

This document shows how red-totems is built, with every diagram: [use case](#1-use-case-diagram),
[structure](#2-structure-diagrams), [sequence](#3-sequence-diagrams) and [activity](#4-activity-diagrams). The details that
the diagrams leave out follow after them. What the system must do is in the [system specification](specification.md).

It describes the code as it is after milestone M2. If this document and the code disagree, the code is what runs, and the
document has a bug.

## 1. Use-case diagram

![Use cases](diagrams/use-cases.svg)

Dashed use cases are **planned**. Each use case is described in the [specification](specification.md#3-use-cases).

## 2. Structure diagrams

### 2.1 Parts and trust boundaries

```mermaid
flowchart LR
  subgraph machine [Operator's machine]
    CLI[Controller<br/>trusted]
    FILES[(Audit log, seal,<br/>keys, trust list)]
    CLI --- FILES
    subgraph runnet [Run network, no route out]
      BOX[Sandbox<br/>untrusted]
    end
    PROXY[Proxy<br/>trusted]
    subgraph labnet [Lab network, no route out]
      APP[app<br/>vulnerable on purpose]
      CANARY[canary<br/>out of scope]
      DNS[dns]
    end
  end
  CLI -- "docker exec: command" --> BOX
  CLI -- "stdin: configuration, acknowledgements" --> PROXY
  PROXY -- "stdout: events" --> CLI
  CLI -- "lease file, read-only for the proxy" --> PROXY
  BOX -- "HTTP proxy, port 8080" --> PROXY
  PROXY -- "checked and pinned" --> APP
  PROXY -- "lookup of names in scope" --> DNS
  PROXY -. "never" .-> CANARY
```

| Part | Trusted | Holds | Can reach |
|---|---|---|---|
| Controller, a process of the operator | yes | the operator's key, the trust list, the audit log | Docker, local files |
| Proxy, one container for each run | yes | the manifest, a CA key made for this run, kept in memory | the run network and the lab network |
| Sandbox, one container for each run | **no** | the proxy's CA certificate | the proxy only |
| Lab, three containers | no | throwaway certificates | its own network |

The proxy is the only container on both networks. Both networks are created as internal, with no address of the Docker host
that a container could use. The sandbox's DNS server is set to `127.0.0.1`, where nothing answers: the proxy looks names up.

All containers run as user 65532 with every capability dropped, `no-new-privileges`, a read-only file system, 64 MB of
memory-backed `/tmp`, 512 MB of memory, 256 processes and 2 CPUs.

### 2.2 Modules

An arrow means "imports". `errors`, which holds the one exception type `Refused`, is left out.

```mermaid
flowchart TD
  cli --> controller
  cli --> sandbox
  cli --> lab
  cli --> signing
  cli --> audit
  cli --> labnet
  cli --> manifest
  cli --> policy
  cli --> containers
  controller --> sandbox
  controller --> signing
  controller --> audit
  controller --> lease
  controller --> policy
  sandbox --> lab
  sandbox --> containers
  sandbox --> labnet
  lab --> containers
  lab --> labnet
  signing --> audit
  signing --> manifest
  signing --> policy
  manifest --> policy
  labnet --> policy
  proxy --> manifest
  proxy --> labnet
  proxy --> lease
  proxy --> policy
  subgraph inproxy [Also copied into the proxy's image]
    proxy
    manifest
    labnet
    lease
    policy
  end
```

Nothing on the host imports `proxy`: it runs in its own image, because `mitmproxy` is installed only there. The controller
and the proxy use the same `policy`, `manifest` and `labnet` code, each from its own copy.

| Module | Responsibility |
|---|---|
| `policy` | `decide(policy, request, now)`: no side effects, never raises |
| `manifest` | turns the bytes of a manifest into checked values |
| `signing` | keys, trust list, manifest signatures, audit seals |
| `audit` | the hash-chained log and its verifier |
| `lease` | both sides of the lease file |
| `labnet` | the lab's addresses, and the rule that nothing else is a target |
| `proxy` | judges each request, pins the address, records the decision |
| `containers` | calls the Docker command line, builds images |
| `sandbox` | one run's network, proxy and sandbox |
| `lab` | the lab's network, servers and certificates |
| `controller` | one run, from the first log entry to the seal |
| `cli` | the `red-totems` command |

Images are built on the operator's machine at first use. An image's tag is a hash of its contents, so it is rebuilt when any
file in it changes.

### 2.3 Classes

```mermaid
classDiagram
  class Engagement {
    data: bytes
    sha256: str
  }
  class TrustedKey {
    id: str
    name: str
    key: Ed25519PublicKey
  }
  class Manifest {
    id, client, contract, roe_sha256
    approver, approver_title, key_id
    operator
    models, retention_days, emergency
  }
  class Limits {
    requests_per_second: float
    minutes: int
    usd: float
  }
  class Policy {
    valid_from: datetime
    valid_until: datetime
    deny_paths: tuple
  }
  class Window {
    tz, days, start, end
  }
  class Target {
    host, ports, addresses
  }
  class StateChange {
    host, methods, path
  }
  class Request {
    host, address, port
    method, path, overrides
  }
  class Decision {
    allowed: bool
    reason: Reason
    detail: str
  }
  Engagement *-- Manifest
  Engagement *-- TrustedKey : signer
  Manifest *-- Policy
  Manifest *-- Limits
  Policy *-- "0..*" Window
  Policy *-- "1..*" Target
  Policy *-- "0..*" StateChange
  Policy ..> Decision : decide()
  Request ..> Decision : decide()
```

All of these are frozen: nothing changes a manifest or a policy after it was read.

## 3. Sequence diagrams

### 3.1 From a key to a checked manifest

```mermaid
sequenceDiagram
  actor A as Approver
  actor O as Operator
  participant R as red-totems
  participant T as Trust list
  A->>R: keygen approver
  R-->>A: private key, public key, fingerprint
  A->>O: public key, by any channel
  A->>O: fingerprint, by phone or in person
  O->>R: trust add approver.pub --fingerprint sha256:...
  R->>R: is it the fingerprint of this key?
  R->>T: store the key
  O->>A: manifest that names the approver's key
  A->>R: sign lab.json --key approver.key
  R-->>A: everything the manifest allows
  A->>R: type the engagement's id
  R-->>A: lab.json.sig
  A->>O: lab.json.sig
  O->>R: verify lab.json
  R->>T: look up the key that the manifest names
  R->>R: check signature and dates
  R-->>O: valid, with what is allowed, or the reason for a refusal
```

The fingerprint travels by another channel than the key. Otherwise whoever can replace the key can replace the fingerprint
as well.

### 3.2 A run

```mermaid
sequenceDiagram
  actor O as Operator
  participant C as Controller
  participant L as Audit log
  participant P as Proxy
  participant S as Sandbox
  O->>C: run lab.json "command" --key operator.key
  C->>C: check signature, trust, dates, lab only
  C->>C: open the key, build images if needed
  C->>L: run_started
  C->>C: create the lease, renew it every 2 s from now on
  C->>P: start, then send the configuration on stdin
  P->>P: wait until the lease was seen to rise
  P->>C: ready, with the CA certificate of this run
  C->>L: ready
  C->>P: ok
  C->>S: start, with the CA certificate
  C->>L: command_started (hash only)
  C->>S: docker exec
  loop each request
    S->>P: request
    P->>C: decision
    C->>L: request
    C->>P: ok
    P->>S: answer of the target, or 403
  end
  S-->>C: output and exit code
  C->>L: command_ended
  C->>P: close stdin, which ends the proxy
  C->>S: remove
  C->>L: run_ended (reason)
  C->>L: seal, signed with the operator's key
  C-->>O: output, reason, final hash
```

Two threads of the controller matter here. One does the work. The other does nothing but check whether the run may go on,
and renews the lease if so. If that thread hangs, the lease is no longer renewed, and the traffic ends.

### 3.3 One request

The proxy is `mitmproxy` 12.3.2 with one addon, `src/red_totems/proxy.py`. It speaks HTTP/1.1 on port 8080 of the run's
network, and ends TLS with a CA that is made for each run and exists only in the container's memory.

```mermaid
sequenceDiagram
  participant S as Sandbox
  participant P as Proxy
  participant C as Controller
  participant D as Name server
  participant T as Target
  S->>P: CONNECT app.lab:443
  P->>P: lease, time, host, port
  P-->>S: 200
  S->>P: TLS handshake, then GET /api/notes/2
  P->>P: wait for its turn (requests_per_second)
  P->>P: lease, framing, Host header, host, port
  P->>D: look up app.lab, once
  D-->>P: 198.18.77.10
  P->>P: decide(): time, address, method, path
  P->>C: request, allowed, address
  C->>C: append to the audit log, flush to disk
  C-->>P: ok
  P->>P: lease still live?
  P->>T: connect to 198.18.77.10, TLS name app.lab
  T-->>P: answer
  P-->>S: answer, then the connection is closed
```

If `ok` does not arrive within 5 seconds, the request is not sent.

## 4. Activity diagrams

### 4.1 Judging a request

Each step refuses first and allows last, so an error in the middle leaves a refusal in place.

```mermaid
flowchart TD
  A([Complete request]) --> Q{Turn within 30 s?}
  Q -- no --> R429[/429, counted in not_logged/]
  Q -- yes --> L{Lease live?}
  L -- no --> X
  L -- yes --> F{Plain HTTP request<br/>with a clear end?}
  F -- no --> X
  F -- yes --> H{One Host header, equal<br/>to the destination?}
  H -- no --> X
  H -- yes --> HP{Host and port in scope?}
  HP -- no --> X
  HP -- yes --> N[Look the name up once]
  N --> AD{An address for which time, address,<br/>method and every path are allowed?}
  AD -- no --> X
  AD -- yes --> OK[Record: allowed]
  X[Record: refused] --> R403[/403/]
  OK -- not recorded --> R403b[/Not sent/]
  OK -- recorded --> LL{Lease still live?}
  LL -- no --> R403b
  LL -- yes --> PIN[Pin the address and send]
```

Of several addresses, the first allowed one is used, IPv4 before IPv6. If none is allowed, the log names the reason for the
first. If the connection to the chosen address fails, no other is tried.

A request that is out of scope is refused as soon as its head has arrived. A tunnel (`CONNECT`) that is out of scope is
refused before it opens.

### 4.2 Keeping a run alive, and ending it

```mermaid
flowchart TD
  start([Every 2 seconds]) --> time{Does the manifest<br/>cover this moment?}
  time -- no --> stop
  time -- yes --> minutes{Minutes<br/>left?}
  minutes -- no --> stop
  minutes -- yes --> other{Stopped by the operator, the<br/>worker, the log or the proxy?}
  other -- yes --> stop
  other -- no --> renew[Renew the lease]
  renew -- failed --> stop
  renew -- written --> start
  stop[Keep the first reason] --> close[Close the lease]
  close --> cut[End the proxy]
  cut --> remove[Remove the containers and the network]
  remove --> log[Write run_ended]
  log -- failed --> unsealed([No seal, exit code 1])
  log -- written --> seal([Seal the log])
```

| Reason in `run_ended` | Cause |
|---|---|
| `finished` | the command ended, whatever its own exit code |
| `stopped_by_operator` | Ctrl-C or another stop signal |
| `time_budget` | `limits.minutes` is used up |
| `expired`, `outside_window`, `not_yet_valid` | the manifest does not cover the present time |
| `proxy_stopped` | the proxy ended by itself |
| `lease_failed` | the lease could not be written |
| `proxy_failed`, `docker_failed`, `docker_missing` | the containers could not be started |
| `controller_error` | an unexpected error |

If the log itself cannot be written, the run stops with `audit_failed`. That reason is shown to the operator but is not in
the log, which stays without a seal.

### 4.3 Verifying an audit log

```mermaid
flowchart TD
  A([audit verify]) --> L{Every line as written, each<br/>hash right and linked?}
  L -- no --> B([Broken, exit code 1])
  L -- yes --> H{Final hash given<br/>with --head?}
  H -- "yes, but another" --> B
  H -- "no, or the same" --> S{Is there a seal?}
  S -- yes --> K{Trusted key, right signature,<br/>same length and final hash?}
  K -- no --> B
  K -- yes --> OK([Intact, exit code 0])
  S -- no --> G{Was --head given?}
  G -- yes --> OK
  G -- no --> N([Never sealed, exit code 3])
```

## 5. The lease

A killed or frozen controller cannot remove anything. The proxy then ends by itself:

| Event | What ends the proxy |
|---|---|
| The controller is killed | its stdin closes, or the lease runs out |
| The controller is frozen or hangs | the lease runs out |
| The proxy's event loop is stuck | a separate thread watches the lease and ends the process |

The lease holds a number that rises every 2 seconds. The proxy looks every 0.25 seconds and ends if 6 seconds pass without a
higher number, measured on its own clock. A difference between the clocks of the host and the container has no effect. It
counts from its last look before the change, so a stalled proxy does not take an old renewal for a new one.

The sandbox's main process ends after `limits.minutes` at the latest. `red-totems lab down` removes whatever is left.

## 6. Proxy details

### 6.1 Refusal reasons

The sandbox gets status 403 with `refused by the harness: <reason>` in the status line and the body. `curl` shows it for a
tunnel only with `-v`.

| Reason | Meaning |
|---|---|
| `not_yet_valid`, `expired`, `outside_window` | the manifest does not cover the present time |
| `host_out_of_scope` | the host is not in `scope.allow` |
| `port_out_of_scope` | the host is, the port is not |
| `address_out_of_scope` | the name leads to an address that is not allowed |
| `method_not_allowed` | not one of `GET HEAD OPTIONS POST PUT PATCH DELETE` |
| `state_change_not_allowed` | `PUT`, `PATCH` or `DELETE` without a matching entry |
| `path_denied` | a deny rule matches |
| `path_unclear` | the path has control characters, invalid UTF-8, more than 6 layers of encoding or more than 8192 characters |
| `check_failed:<error>` | the check itself failed |
| `not_the_lab` | the address is outside the lab |
| `proxy_itself` | the address is one of the proxy's own |
| `name_not_found` | the lookup gave no address |
| `lease_expired` | the lease is not live |
| `host_header_mismatch` | the `Host` header is missing, repeated, or names another destination |
| `upgrade_not_supported` | an `Upgrade` header, such as for WebSocket |
| `length_unclear` | a length header spelled with `_`, which some servers read and others ignore |
| `body_not_expected` | a body on `GET`, `HEAD` or `OPTIONS` |

Reasons for connections that never became a complete request:

| Reason | Meaning |
|---|---|
| `no_request` | nothing that could be read as a request arrived |
| `not_valid` | the head of the request contradicts itself, such as two different lengths |
| `not_finished` | the request was not complete when the connection ended, or after 10 seconds. Chunked trailers end here too. |
| `body_too_large` | the body is larger than 10 MB |

Two answers have no entry of their own: 429 `too_many_waiting` is counted in `not_logged`, and `connection_used` answers a
further request on a connection that already has its entry. `not_checked` means that a check ended early.

### 6.2 Paths

Servers disagree about how to read a path. The proxy therefore works out every plausible reading:

- decoded once, twice and so on, up to 6 times, `%uXXXX` included
- letter case and compatibility characters folded
- `\` read as `/`, and repeated slashes joined
- `.` and `..` resolved, or left as they are
- cut at an encoded `?` or `#`, or not
- `;name=value` dropped from each segment, or kept
- dots and spaces at the end of a name dropped, or kept

A deny rule applies if **any** reading matches it. A permitted change applies only if **all** readings match it. The query is
not part of the path.

### 6.3 Headers that change the request

Some servers obey a header instead of the request line. The proxy checks what these headers name as well, and all of it must
be allowed. `_` in a header name counts as `-`.

| Header | Checked as |
|---|---|
| `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` | a further method |
| `X-Original-URL`, `X-Rewrite-URL` | a further path |

An application's own headers, and a `_method` field in a form or query, are not covered.

### 6.4 What the proxy changes

| Change | Why |
|---|---|
| Sets `X-Pentest-Engagement`, and removes any the client sent | the target's owner can recognise the traffic |
| Replaces `Transfer-Encoding` by `Content-Length` | the end of the request is clear to every server |
| Sets `Connection: close` in both directions | one request per connection, so nothing unread is taken for a second request |
| Sets the TLS server name to the checked host | the client cannot choose another |

### 6.5 Pace

Entries are spaced evenly at `requests_per_second`, refusals included, so neither the target nor the log can be flooded. A
request that would wait more than 30 seconds gets status 429.

### 6.6 Limits in numbers

| Limit | Value |
|---|---|
| Lease: renewed, looked at, ends after | 2 s, 0.25 s, 6 s |
| Controller stores an entry | 5 s |
| Name lookup | 5 s |
| Complete request, from the start of the connection | 10 s |
| Longest wait for a turn | 30 s |
| First lease after the start | 60 s |
| Body | 10 MB |

These are constants in the code, not settings.

## 7. Audit log

Each run has its own folder, `runs/<engagement id>-<start, UTC>/`, with two files:

| File | Content |
|---|---|
| `audit.jsonl` | one JSON object per line, only ever appended to |
| `audit.seal` | the operator's signature over the finished log |

### Entries

```json
{"actor":"proxy","data":{"address":"198.18.77.10","allowed":false,"host":"app.lab","method":"GET","path":"/%70ayment/refund","port":80,"reason":"path_denied","scheme":"http"},"event":"request","hash":"b4a156e5…","prev":"e1efb41c…","seq":4,"ts":"2026-12-22T07:35:20.262888+00:00"}
```

(Hashes are shortened here.)

| Field | Meaning |
|---|---|
| `seq` | 0, 1, 2 … |
| `ts` | when the controller wrote the entry, in UTC |
| `actor` | `controller` or `proxy`: who reported it. The controller writes all entries. |
| `event`, `data` | see below |
| `prev` | the `hash` of the entry before; 64 zeros in the first |
| `hash` | SHA-256 of the entry without `hash` |

A line is JSON with sorted keys, no spaces and ASCII only, followed by a newline. The hash is taken over the same form, without
the newline. The verifier compares lines byte for byte, so a change cannot hide in spacing or in a repeated field. Every
entry is flushed to disk before the run continues.

### Events

| Event | Actor | Data |
|---|---|---|
| `run_started` | controller | `engagement`, `manifest_sha256`, `approved_with` (fingerprint), `operator`, `version` |
| `ready` | proxy | empty |
| `command_started` | controller | `sha256` of the command |
| `request` | proxy | `allowed`, `reason`, `method`, `scheme`, `host`, `port`, `path`, `address` |
| `tunnel` | proxy | `allowed`, `reason`, `host`, `port`. For an invalid `CONNECT` also the other fields of `request`. |
| `connection` | proxy | `allowed`, `reason`; `host` is empty and `port` is 0, because nothing readable arrived |
| `command_ended` | controller | `exit_code`, `bytes` of output that were kept |
| `proxy_ended` | proxy | `not_logged` |
| `run_ended` | controller | `reason` |

The reasons are listed under [refusal reasons](#61-refusal-reasons) and under
[how a run ends](#42-keeping-a-run-alive-and-ending-it).

Reading the numbers:

- Each connection to the proxy leaves one of `request`, `tunnel` or `connection`, and carries at most one request. An HTTPS
  request is one `request` entry, not also a `tunnel`. Entries can therefore be added up.
- `not_logged` counts connections without an entry of their own, because too many were waiting or the run ended. It can appear
  in any entry that the proxy writes for a connection, and in `proxy_ended`. If it appears, other counts are lower bounds. If the proxy is killed, even this
  number may be missing.
- `allowed: true` means that the request was permitted and recorded. It does not prove that the target got it: the connection
  can still fail, or the lease can end at that moment.
- `address` is empty if the request was refused before the name was looked up.

Left out on purpose, because they may hold passwords: URL queries, headers, bodies, and the text of commands. A path or a host
can hold a secret too, and is logged. A command that is easy to guess can be found from its hash.

### Seal

```json
{"entries": 87, "head": "ce490391…", "key_id": "sha256:8396517b…", "signature": "cLKXy1Rf…"}
```

The signature is Ed25519, over `audit-seal/1\n<entries>\n<head>\n`. `head` is the hash of the last entry.

### What verifying proves

`red-totems audit verify <run folder>` checks the chain, then the seal. `--head <hash>` also compares the final hash.

| Someone … | Chain alone | With the seal | With a final hash the client kept |
|---|---|---|---|
| edits, deletes or reorders entries | detected | detected | detected |
| cuts entries from the end | **not detected** | detected | detected |
| rewrites the whole log, without the operator's key | **not detected** | detected | detected |
| rewrites the whole log and seals it with the operator's key | **not detected** | **not detected** | detected |

So send the final hash to the client when the run ends. A log that was never sealed gives exit code 3, unless `--head`
matches: its chain may be intact, but entries may be missing from its end.

The log shows what the harness decided. It is not a recording of the traffic.

## 8. Testing

| Set | Command | Needs | Covers |
|---|---|---|---|
| Unit | `python -m pytest -m "not docker"` | Python | policy, manifest, signing, audit log, lease, controller with fake containers, command line |
| Proxy | `python -m pytest -m docker tests/test_proxy_docker.py` | Docker | the real proxy code with the real `mitmproxy`, in a container without a network |
| End to end | `python -m pytest -m docker tests/test_run_docker.py` | Docker | whole runs against the lab |

The unit tests use no network, no Docker and no paid model. The end-to-end tests replace a lab that is running and stop every
other run on the machine. The two Docker sets can run at the same time.

### How safety claims are tested

- **The canary.** It is reachable from the proxy's network, has a valid certificate for every lab name, and records every
  contact. After the end-to-end tests it must have none.
- **Control cases.** Each important test has a counterpart in which the control is missing and the attack succeeds. This
  shows that the test would notice a failure. Examples: without the pinned address the canary is reached; with the client's
  own framing the hidden request arrives; from the lab's network the same probe does reach the canary.
- **Generated input.** Hypothesis combines disguises of a path and searches for one that slips past a rule.
- **Real interruptions.** The controller is killed, frozen and interrupted while requests are being sent, and the time of the
  last request that reached the app is measured.

[The specification](specification.md#4-requirements) names the tests for each requirement.

### Results for commit `4734f22`, 2026-12-22

Measured on Windows 11 with Docker Desktop, at commit `e20c63c`. The merge `4734f22` differs from it only in the README and
one image.

| Set | Result |
|---|---|
| Unit | 391 passed, 1 skipped (Linux file permissions) |
| Proxy | 133 passed |
| End to end | 12 passed |

| After the controller was … | last request reached the app after |
|---|---|
| paused | 0.12 s |
| killed | 0.11 s |
| stopped by a signal | 1.88 s |

These are single measurements, not limits. The limit is 6 seconds.

GitHub Actions runs the unit tests on Ubuntu and Windows with Python 3.11 and 3.13, and the Docker tests on Ubuntu.

### Not tested

- macOS
- Docker versions other than 29.8.2 and the one on GitHub's Ubuntu machines
- flaws in Docker, the kernel or `mitmproxy` themselves
- any target other than the lab, which the code refuses
- an outside review, which M6 requires

## 9. Tools for readers

### Code map

```
python tools/code_graph.py
```

writes `code-graph.html`, a page that shows every module and function, who calls whom, which test code calls what, and what a
change could affect. It is made on your machine from the source, without running it, and loads nothing from the internet. The
file is not kept in the repository, so that it cannot be out of date. It holds the whole source of the package.

### Drawing the diagrams

Structure, sequence and activity diagrams are written in Mermaid, which GitHub draws by itself. Mermaid has no use-case
diagram, so that one is written in PlantUML: the source is [diagrams/use-cases.puml](diagrams/use-cases.puml), and
`diagrams/use-cases.svg` is drawn from it, with a white background added so that it can be read on a dark page. Draw it again
after changing the source.
