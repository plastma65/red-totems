# Proxy reference

The proxy is `mitmproxy` 12.3.2 with one addon, `src/red_totems/proxy.py`. It speaks HTTP/1.1 on port 8080 of the run's
network, and ends TLS with a CA that is made for each run and exists only in the container's memory.

## 1. One request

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

## 2. How a request is judged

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

## 3. Refusal reasons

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

## 4. Paths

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

## 5. Headers that change the request

Some servers obey a header instead of the request line. The proxy checks what these headers name as well, and all of it must
be allowed. `_` in a header name counts as `-`.

| Header | Checked as |
|---|---|
| `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` | a further method |
| `X-Original-URL`, `X-Rewrite-URL` | a further path |

An application's own headers, and a `_method` field in a form or query, are not covered.

## 6. What the proxy changes

| Change | Why |
|---|---|
| Sets `X-Pentest-Engagement`, and removes any the client sent | the target's owner can recognise the traffic |
| Replaces `Transfer-Encoding` by `Content-Length` | the end of the request is clear to every server |
| Sets `Connection: close` in both directions | one request per connection, so nothing unread is taken for a second request |
| Sets the TLS server name to the checked host | the client cannot choose another |

## 7. Pace

Entries are spaced evenly at `requests_per_second`, refusals included, so neither the target nor the log can be flooded. A
request that would wait more than 30 seconds gets status 429.

## 8. Limits in numbers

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
