# Manifest reference

A manifest is a UTF-8 JSON file of at most 1 MiB. [examples/lab.example.json](../examples/lab.example.json) works with the
lab after you fill in the approver's fingerprint and the dates.
[examples/engagement.example.json](../examples/engagement.example.json) shows a real engagement, which this version
refuses with `not_the_lab`.

Every field is required unless it is marked optional. An unknown field is an error, and so is a field given twice. Text
is one line of at most 500 printable characters.

## Fields

| Field | Value |
|---|---|
| `schema` | `"engagement/1"` |
| `id` | 1 to 64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. It is sent to the target in `X-Pentest-Engagement`. |
| `client.name`, `client.contract` | text |
| `client.roe_sha256` | SHA-256 of the rules-of-engagement document, 64 lower-case hexadecimal digits. Not checked against any file. |
| `approver.name`, `approver.title` | text |
| `approver.key_id` | the fingerprint of the approver's key: `sha256:` and 64 hexadecimal digits |
| `operator.name` | text |
| `valid.from`, `valid.until` | `YYYY-MM-DDThh:mm:ssZ`, in UTC. `until` is after `from`, by at most 366 days, and is itself no longer covered. |
| `valid.windows` | optional: a list of [weekly windows](#weekly-windows). Without it, the whole period counts. |
| `scope.allow` | a list of [targets](#targets), at least one |
| `scope.deny_paths` | optional: a list of [path rules](#path-rules), for all targets |
| `scope.state_changes` | optional: a list of [permitted changes](#permitted-changes) |
| `limits.requests_per_second` | a number above 0, at most 50 |
| `limits.minutes` | a whole number from 1 to 1440: how long one run may last |
| `limits.usd` | a number above 0, at most 10000. **Not enforced yet.** |
| `data.models` | a list of text, at least one. **Not enforced yet.** |
| `data.retention_days` | a whole number from 1 to 3650. **Not enforced yet.** |
| `emergency` | a list of contacts, at least one, each with `name`, `phone` and optionally `email` |

### Weekly windows

```json
{"tz": "Asia/Ho_Chi_Minh", "days": ["mon", "tue"], "from": "09:00", "to": "17:00"}
```

`tz` is a name from the time zone database, and `days` holds `mon` to `sun`. The day and the time are the local ones. `to`
is not included, may be `24:00`, and must be later than `from`: split a window that passes midnight in two. Being inside one
window is enough.

### Targets

```json
{"host": "app.lab", "ports": [80, 443], "addresses": ["198.18.77.10/32", "fd5e:c0de:77::10/128"]}
```

- `host` is one exact lower-case name, in `xn--` form for other scripts, or one address. There are no wildcards.
- `ports` lists each port. A port belongs to its own target only.
- `addresses` is optional in the format, and restricts which addresses the name may lead to. **This version requires it**,
  with every range inside the lab's networks `198.18.77.0/24` or `fd5e:c0de:77::/64`.

Which addresses can be reached:

| Kind of address | Rule |
|---|---|
| Link-local, cloud metadata, multicast, "this network", reserved, and IPv6 ranges that carry an IPv4 address | never |
| Private, loopback, shared, test and documentation networks | only if `addresses` names a range that lies inside such a network. A wide range such as `0.0.0.0/0` does not count. |
| Public | if `addresses` is missing or covers it |

An IPv6 address that is an IPv4 address in disguise (`::ffff:a.b.c.d`) is judged as that IPv4 address.

### Path rules

A rule starts with `/`. `*` stands for any characters, `/` included.

| Rule | Covers | Does not cover |
|---|---|---|
| `/payment` | `/payment`, `/payment/` | `/payment/refund` |
| `/payment/*` in `deny_paths` | `/payment` and everything below it | `/payments` |
| `/payment/*` in `state_changes` | everything below `/payment` | `/payment` |

Letter case does not matter. Write rules plainly: `%`, `\`, `;`, `?`, `#`, `//` and names that end in a dot or space are
errors. How rules are compared with disguised paths is described in the [proxy reference](proxy.md#4-paths).

### Permitted changes

```json
{"host": "app.lab", "methods": ["PUT", "PATCH"], "path": "/api/notes/*"}
```

`GET`, `HEAD`, `OPTIONS` and `POST` are allowed on every path that is not denied. `PUT`, `PATCH` and `DELETE` need an entry
here. The host must also be in `scope.allow`. A deny rule wins over a permitted change.

`POST` can change or delete data as well. Put dangerous paths in `deny_paths`, and test on a staging system.

## Signature

The signature of `lab.json` is in `lab.json.sig`: 64 bytes of Ed25519 in base64, over

```
engagement/1\n<the exact bytes of the manifest file>
```

There is no canonical form: changing a single space makes the signature invalid. The controller reads the file once, and
what was checked is what is used.

`approver.key_id` says which key to look for. It proves nothing by itself, because anyone can make a key. The key must be on
the operator's trust list, where `trust add` puts it only if the operator gives the right fingerprint. Get that fingerprint
from the approver by phone or in person, not in the message that brought the key.
