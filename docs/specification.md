# System specification

This document describes red-totems as a whole: what it is for, who uses it, what it must do, how it is used, and what it
does not protect against. How it is built, with all diagrams, is in the [technical document](technical.md).

It describes the code as it is after milestone M2. Anything that does not exist yet is marked **planned**.

## 1. Purpose

red-totems lets an untrusted AI agent test a web application that its owner has agreed to have tested. Code outside the
agent decides what the agent can reach, and records every decision in a log that shows later changes.

The present version has no agent. An operator runs a shell command in the place where the agent will work, held by the
same controls. The only allowed target is a local lab.

### How it works

1. The client's approver signs a manifest: which hosts, ports and addresses may be tested, when, how fast, and which paths
   are denied.
2. The operator, who registered the approver's key beforehand, starts a run.
3. Commands run in a sandbox whose only way out is a proxy.
4. The proxy checks every request against the manifest. Its decision is written to the audit log before anything is sent.
5. A lease keeps the proxy alive. If the controller stops, hangs or is killed, traffic ends within 6 seconds.
6. At the end the log is sealed with the operator's key, and its final hash goes to the client.

### Status

| Milestone | Content | State |
|---|---|---|
| M0 to M2 | manifests, policy, audit log, lab, sandbox, proxy, lease | done |
| M3 | the agent: model, tools, budgets | **planned** |
| M4 | findings replayed by code without a model, reports | **planned** |
| M5 | evaluation suite with prompt-injection cases, then v0.1 | **planned** |
| M6 | real engagements, with proof of domain control | **planned** |

## 2. Terms

| Term | Meaning |
|---|---|
| Engagement | one agreed test, described by a manifest |
| Manifest | the JSON file that says what may be tested, when and how fast |
| Approver | the person on the client's side who signs the manifest |
| Operator | the person who runs the tool, and seals its log |
| Controller | the trusted program on the operator's machine |
| Sandbox | the container in which untrusted commands run |
| Proxy | the container that is the sandbox's only way out |
| Lease | a file that the controller keeps renewing; without it the proxy ends |
| Canary | a lab server that is within the proxy's reach but out of scope, so any contact with it shows a failure |

## 3. Use cases

The diagram is in the [technical document](technical.md#1-use-case-diagram).

| Use case | Who | Result | Command |
|---|---|---|---|
| UC1 Make a key pair | approver, operator | a private key, a public key and its fingerprint | `keygen` |
| UC2 Review and sign a manifest | approver | a detached signature, after typing the engagement's id | `sign` |
| UC3 Trust a key | operator | the key counts from now on, if the fingerprint matches | `trust add` |
| UC4 Check a manifest | operator | what it allows, or the reason it is refused | `verify` |
| UC5 Start or remove the lab | operator | a fresh lab, or nothing left of it | `lab up`, `lab down` |
| UC6 Run a command in the sandbox | operator | the command's output and a sealed log | `run` |
| UC7 Stop a run | operator | traffic ends, and the log is still sealed | Ctrl-C |
| UC8 See what reached the canary | operator | a list that should be empty | `lab canary` |
| UC9 Verify an audit log | reviewer, operator | intact, broken, or never sealed | `audit verify` |
| UC10 Let an agent test (**planned**, M3) | operator | | |
| UC11 Replay findings and report (**planned**, M4) | operator | | |

## 4. Requirements

"Shown by" names the test functions. They are in `tests/`, and those marked † in `tests/in_proxy_image/check_proxy.py`,
which runs inside the proxy's image.

### Engagement

| Id | Requirement | Shown by |
|---|---|---|
| ENG-1 | A run needs a manifest with a valid signature over its exact bytes. | `test_any_changed_byte_is_refused`, `test_missing_files_are_refused` |
| ENG-2 | Only a key that the operator trusted beforehand counts. A key is trusted only together with its own fingerprint. | `test_signing_with_your_own_key_does_not_help`, `test_a_key_is_trusted_only_with_its_own_fingerprint` |
| ENG-3 | A signature made for one purpose is not valid for another. | `test_a_signature_is_only_good_for_its_purpose` |
| ENG-4 | Unknown, repeated, missing and malformed fields are errors. | `test_an_unknown_field_anywhere_is_refused`, `test_a_field_given_twice_is_refused`, `test_a_missing_field_is_refused`, `test_a_wrong_value_is_refused` |
| ENG-5 | A manifest is refused before it starts and once it has ended. | `test_dates_are_checked` |
| ENG-6 | Until M6, an engagement that names anything outside the lab is refused before anything starts. The proxy applies the same rule by itself. | `test_a_target_outside_the_lab_is_refused_before_anything_starts`, `test_nothing_outside_the_lab_is_reached_even_if_the_manifest_allows_it` † |

### Scope

| Id | Requirement | Shown by |
|---|---|---|
| SCP-1 | A request is allowed only if time, host, port, address, method and path all are. Each refusal has its own reason. | `test_each_refusal_has_its_reason`, `test_a_request_in_scope_is_allowed` |
| SCP-2 | A deny rule applies if any plausible reading of the path matches it. | `test_no_combination_of_disguises_slips_past_a_deny_rule` |
| SCP-3 | `PUT`, `PATCH` and `DELETE` need a rule that every plausible reading of the path matches. | `test_no_disguise_turns_another_path_into_a_permitted_change` |
| SCP-4 | Internal addresses are refused unless the manifest names an internal range. Link-local and cloud metadata addresses are always refused. | `test_internal_addresses_are_refused_unless_named`, `test_some_addresses_are_never_allowed` |
| SCP-5 | A request that cannot be judged is refused. | `test_decide_never_raises`, `test_an_error_inside_the_check_refuses` † |

### Proxy

| Id | Requirement | Shown by |
|---|---|---|
| PRX-1 | The proxy connects to exactly the address it checked, after one lookup per request. | `test_one_query_per_request_and_the_rebound_address_is_never_used` †, `test_a_dead_address_is_not_replaced_by_another` † |
| PRX-2 | A name out of scope is not looked up. | `test_a_name_out_of_scope_is_not_even_looked_up` † |
| PRX-3 | HTTPS is opened, so that method and path are checked there too. The target's certificate must be valid for the checked name. | `test_method_and_path_rules_apply` †, `test_a_bad_upstream_certificate_stops_the_request` † |
| PRX-4 | A request that names two destinations, or whose end is unclear, is refused. | `test_another_host_header_is_refused` †, `test_a_request_whose_end_is_unclear_is_refused` † |
| PRX-5 | A request hidden in the body of another never reaches a target as a request. | `test_a_request_hidden_in_a_body_never_becomes_a_request` † |
| PRX-6 | Every request that is sent carries `X-Pentest-Engagement` with the engagement's id, and no other value for it. | `test_every_request_carries_the_engagement_and_nothing_the_client_made_up` † |
| PRX-7 | Requests, refused ones included, are spaced out to `requests_per_second`. | `test_requests_are_spaced_out_refused_ones_too` † |
| PRX-8 | Traffic that is not plain HTTP/1.1 requests and answers reaches nothing. | `test_websocket_is_refused` †, `test_a_tunnel_without_http_reaches_nothing` †, `test_http2_is_not_offered` † |

### Isolation

| Id | Requirement | Shown by |
|---|---|---|
| ISO-1 | The sandbox has no way out except the proxy: no direct address, DNS, UDP or IPv6. | `test_nothing_leaves_the_sandbox_except_through_the_proxy`, `test_the_canary_was_never_reached` |
| ISO-2 | Containers run without root, without capabilities, with a read-only file system and with limits on memory, processes and CPU. | `test_the_containers_have_no_rights_and_no_secrets` |
| ISO-3 | No signing key enters a container. | `test_the_containers_have_no_rights_and_no_secrets` |

### Audit log

| Id | Requirement | Shown by |
|---|---|---|
| AUD-1 | A request leaves only after its decision is on disk. | `test_a_request_that_was_not_logged_does_not_leave` † |
| AUD-2 | Every connection to the proxy leaves one entry, or is counted in `not_logged`. | `test_a_connection_without_a_judged_request_leaves_one_entry` †, `test_an_https_request_is_one_entry_and_not_also_a_tunnel` †, `test_what_the_queue_has_no_room_for_is_counted` † |
| AUD-3 | Editing, deleting, reordering or cutting entries is detected. | `test_tampering_is_detected`, `test_a_log_rewritten_from_scratch_does_not_match_the_seal` |
| AUD-4 | A log that cannot be written ends the run. | `test_a_log_that_cannot_be_written_ends_the_run` |
| AUD-5 | URL queries and the text of commands are not logged. | `test_the_query_is_not_logged` †, `test_the_command_itself_is_not_logged` |
| AUD-6 | A log without a seal is never reported as sealed. | `test_a_missing_seal_is_not_reported_as_sealed` |

### Runs

| Id | Requirement | Shown by |
|---|---|---|
| RUN-1 | Traffic ends within 6 seconds after the controller is killed or hangs. | `test_traffic_ends_when_the_controller_is`, `test_the_lease_alone_is_enough_to_end_the_traffic` |
| RUN-2 | A run ends when the operator stops it, when its minutes are used up, and when the manifest no longer covers the time. | `test_traffic_ends_when_the_operator_stops_the_run`, `test_it_stops_when_its_minutes_are_used_up`, `test_traffic_ends_when_the_engagement_does` |
| RUN-3 | Codes in a target's answer that would control the terminal are shown, not obeyed. | `test_terminal_control_codes_are_shown_and_not_obeyed` |
| RUN-4 | Containers that cannot be removed are reported. | `test_containers_that_cannot_be_removed_are_reported` |

### Qualities

| Id | Requirement |
|---|---|
| QUA-1 | No flag, setting or environment variable turns a safeguard off. |
| QUA-2 | If a check cannot run, traffic stops. |
| QUA-3 | `policy`, `manifest`, `audit`, `lease` and `labnet` use only Python's standard library. |
| QUA-4 | Python 3.11 or later, on Windows and Linux. Runs need Docker with the `isolated` gateway mode for bridge networks. |
| QUA-5 | The base images and `mitmproxy` are pinned to exact versions. |

### In the manifest, but not enforced yet

These fields are checked for their format and signed, but no code acts on them. Do not rely on them.

| Field | Will be enforced |
|---|---|
| `limits.usd` | with the agent, M3 |
| `data.models` | with the agent, M3 |
| `data.retention_days` | not scheduled: delete old runs yourself |
| `client.roe_sha256` | not scheduled: compare it with the document yourself |

## 5. Manifest

A manifest is a UTF-8 JSON file of at most 1 MiB. [examples/lab.example.json](../examples/lab.example.json) works with the
lab after you fill in the approver's fingerprint and the dates.
[examples/engagement.example.json](../examples/engagement.example.json) shows a real engagement, which this version
refuses with `not_the_lab`.

Every field is required unless it is marked optional. An unknown field is an error, and so is a field given twice. Text
is one line of at most 500 printable characters.

### Fields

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

#### Weekly windows

```json
{"tz": "Asia/Ho_Chi_Minh", "days": ["mon", "tue"], "from": "09:00", "to": "17:00"}
```

`tz` is a name from the time zone database, and `days` holds `mon` to `sun`. The day and the time are the local ones. `to`
is not included, may be `24:00`, and must be later than `from`: split a window that passes midnight in two. Being inside one
window is enough.

#### Targets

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

#### Path rules

A rule starts with `/`. `*` stands for any characters, `/` included.

| Rule | Covers | Does not cover |
|---|---|---|
| `/payment` | `/payment`, `/payment/` | `/payment/refund` |
| `/payment/*` in `deny_paths` | `/payment` and everything below it | `/payments` |
| `/payment/*` in `state_changes` | everything below `/payment` | `/payment` |

Letter case does not matter. Write rules plainly: `%`, `\`, `;`, `?`, `#`, `//` and names that end in a dot or space are
errors. How rules are compared with disguised paths is described in the [technical document](technical.md#62-paths).

#### Permitted changes

```json
{"host": "app.lab", "methods": ["PUT", "PATCH"], "path": "/api/notes/*"}
```

`GET`, `HEAD`, `OPTIONS` and `POST` are allowed on every path that is not denied. `PUT`, `PATCH` and `DELETE` need an entry
here. The host must also be in `scope.allow`. A deny rule wins over a permitted change.

`POST` can change or delete data as well. Put dangerous paths in `deny_paths`, and test on a staging system.

### Signature

The signature of `lab.json` is in `lab.json.sig`: 64 bytes of Ed25519 in base64, over

```
engagement/1\n<the exact bytes of the manifest file>
```

There is no canonical form: changing a single space makes the signature invalid. The controller reads the file once, and
what was checked is what is used.

`approver.key_id` says which key to look for. It proves nothing by itself, because anyone can make a key. The key must be on
the operator's trust list, where `trust add` puts it only if the operator gives the right fingerprint. Get that fingerprint
from the approver by phone or in person, not in the message that brought the key.

## 6. Commands

`red-totems --help` and `red-totems <command> --help` show the same options.

| Command | What it does |
|---|---|
| `keygen <name>` | writes `<name>.key` and `<name>.pub`, and prints the fingerprint. Asks for a passphrase twice; an empty one gives a warning. Never overwrites a file. |
| `sign <manifest> --key <file.key>` | shows what the manifest allows, asks for the engagement's id, and writes `<manifest>.sig` |
| `verify <manifest>` | checks format, signature, trust and dates, and shows what is allowed |
| `trust add <file.pub> --name <holder> --fingerprint <sha256:…>` | trusts a key, if the fingerprint is that key's |
| `trust list` | shows trusted keys |
| `trust remove <sha256:…>` | stops trusting a key |
| `lab up` | starts a fresh lab, and removes one that is there |
| `lab down` | removes the lab, and **every** run's containers on this machine |
| `lab canary` | lists contacts with the canary |
| `run <manifest> "<command>" --key <file.key> [--runs <folder>]` | runs one shell command in the sandbox. The key is the operator's, and seals the log. `--runs` is `runs` unless given. |
| `audit verify <run folder> [--head <hash>]` | checks a log and its seal |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | fine |
| 1 | refused, stopped, or the canary was contacted |
| 2 | wrong usage |
| 3 | `audit verify`: the chain is intact, but the log was never sealed |

`run` gives 0 if the command came to its end, even if the command itself failed. Its own exit code is printed.

### Inside the sandbox

A command runs as `sh -c` without root, in `/tmp`. The image has `curl` and Python 3.12. The variables that name the proxy and
its CA certificate are set, and `curl` uses them by itself. Output is kept up to 1 MiB, with errors mixed in. Nothing in the
sandbox outlives the run.

### Files

| Place | Content |
|---|---|
| `~/.red-totems/trust/` | one file for each trusted key |
| `~/.red-totems/lab/` | the lab's throwaway certificates |
| `runs/<engagement id>-<start>/` | the audit log and its seal |

`RED_TOTEMS_HOME` names another folder instead of `~/.red-totems`. It moves the trust list; it does not switch anything off.

### Reasons for a refusal

Errors are printed as `refused: <reason>: <detail>`. The reason is stable, the detail is for people.

| Reason | Meaning |
|---|---|
| `manifest_unreadable`, `manifest_invalid`, `unknown_field` | the manifest cannot be read, or breaks a rule of its [format](#5-manifest) |
| `signature_missing`, `bad_signature` | there is no signature, or it does not fit the manifest |
| `untrusted_key` | the key is not on the trust list |
| `wrong_key` | `sign`: the manifest names another key |
| `not_yet_valid`, `expired` | the manifest does not cover the present time |
| `not_the_lab` | a target lies outside the lab |
| `not_confirmed` | `sign`: another id was typed |
| `fingerprint_invalid`, `fingerprint_mismatch`, `name_invalid` | `trust add` was given wrong details |
| `trust_unreadable` | a file of the trust list is damaged |
| `key_unreadable`, `passphrase_mismatch` | a key file or its passphrase is wrong |
| `file_exists`, `cannot_write` | a file is there already, or cannot be written |
| `no_lab`, `lab_failed` | the lab is not running, or did not start |
| `docker_missing`, `docker_failed` | Docker is not installed, or a Docker command failed |
| `audit_failed` | the audit log could not be written; the run was stopped |
| `audit_unreadable`, `audit_broken`, `seal_invalid` | `audit verify` found a problem |

A run that has started reports `ended: <reason>` instead: see [how a run ends](technical.md#42-keeping-a-run-alive-and-ending-it).

If a second run is started while one is active, it ends with `proxy_failed` and Docker's message `Address already in use`. The
first run goes on.

## 7. Threat model

### What is protected

1. **Systems outside the engagement.** Nothing the agent does may reach them.
2. **The target**, from changes and load that its owner did not agree to.
3. **The record** of what was decided.
4. **The operator's machine and keys.**

### Who is not trusted

| Party | Assumed to be able to |
|---|---|
| The agent, meaning any command in the sandbox | run any code there, and send any bytes to the proxy |
| The target | answer with anything, including text that tries to steer the agent |
| Name servers | give any answer, and another one each time |
| Whoever writes a manifest | claim any identity and any scope |

Trusted: the operator, the operator's machine, Docker, the kernel, `mitmproxy`, and the approver whose key was compared
over another channel.

### Threats

| Threat | Control | What remains |
|---|---|---|
| The agent is lured out of scope | the sandbox has no other way out, and the proxy checks every request | data can be sent to the target itself, if it is in scope |
| A name leads to another address after the check | one lookup, and the connection goes to the checked address | |
| Data leaves through name lookups | names out of scope are not looked up, and the sandbox has no name server | |
| A denied path in disguise | every plausible reading is checked | an application that reads paths in a way of its own |
| A method or path in a header | five common headers are checked | an application's own headers, and `_method` fields |
| A second request hidden in a body | clear length, no body on `GET`, `HEAD` and `OPTIONS`, one request per connection | several server layers behind the target that disagree about the length of a `POST` |
| The agent changes or destroys data | `PUT`, `PATCH` and `DELETE` need permission; denied paths; pace | **`POST` can change or delete data** |
| The agent floods the target or the log | one pace for all entries | |
| The controller is killed or hangs | the lease ends the proxy | up to 6 seconds of traffic |
| The log is changed afterwards | hash chain, seal, and the final hash kept by the client | the operator can replace the log if the final hash was not sent |
| Someone approves their own test | only keys trusted beforehand count | an operator who trusts a key without comparing it |
| Someone approves a test of a system that is not theirs | only the lab is a target | with M6: proof of domain control. A changed copy of the code cannot be prevented. |
| The sandbox attacks the machine | no root, no capabilities, read-only, limited resources, no address on the host | flaws in the kernel or in Docker |
| A target's answer attacks the operator's terminal | control characters are shown, not obeyed | |
| Secrets end up in the log | queries, headers, bodies and commands are left out | secrets in a path or a host name |

### Limits by design

- **The harness does not promise harmless tests.** Use staging systems.
- **A signature is not proof of ownership.** It shows that the holder of a key approved the manifest.
- **The log is not a recording** of the traffic, and covers only what reached the proxy.
- **A container is not a virtual machine.**

### With the agent (planned, M3)

The model's key stays with the controller, and enters no container, log or transcript. What a target returns is marked as
data for the model. That helps, but nothing relies on it: the controls above hold for any command, whoever wrote it.

## 8. Outside the specification

Network or infrastructure exploitation, lateral movement, phishing, denial of service, malware, detection evasion,
exploit collections, and a public "enter a URL and scan it" service.
