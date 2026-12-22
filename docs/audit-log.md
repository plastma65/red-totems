# Audit log reference

Each run has its own folder, `runs/<engagement id>-<start, UTC>/`, with two files:

| File | Content |
|---|---|
| `audit.jsonl` | one JSON object per line, only ever appended to |
| `audit.seal` | the operator's signature over the finished log |

## Entries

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

## Events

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

Reasons are listed in the [proxy reference](proxy.md#3-refusal-reasons) and in the
[architecture](architecture.md#5-how-a-run-ends).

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

## Seal

```json
{"entries": 87, "head": "ce490391…", "key_id": "sha256:8396517b…", "signature": "cLKXy1Rf…"}
```

The signature is Ed25519, over `audit-seal/1\n<entries>\n<head>\n`. `head` is the hash of the last entry.

## What verifying proves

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
