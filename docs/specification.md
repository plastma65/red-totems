# Specification

## 1. Purpose

red-totems lets an untrusted AI agent test a web application that its owner has agreed to have tested. Code outside the
agent decides what the agent can reach, and records every decision in a log that shows later changes.

The present version has no agent. An operator runs a shell command in the place where the agent will work, held by the
same controls. The only allowed target is a local lab.

### Terms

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

## 2. Use cases

![Use cases](diagrams/use-cases.svg)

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

## 3. Requirements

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

## 4. In the manifest, but not enforced yet

These fields are checked for their format and signed, but no code acts on them. Do not rely on them.

| Field | Will be enforced |
|---|---|
| `limits.usd` | with the agent, M3 |
| `data.models` | with the agent, M3 |
| `data.retention_days` | not scheduled: delete old runs yourself |
| `client.roe_sha256` | not scheduled: compare it with the document yourself |

## 5. Outside the specification

Network or infrastructure exploitation, lateral movement, phishing, denial of service, malware, detection evasion,
exploit collections, and a public "enter a URL and scan it" service.
