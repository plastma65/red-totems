# Command reference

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

## Exit codes

| Code | Meaning |
|---|---|
| 0 | fine |
| 1 | refused, stopped, or the canary was contacted |
| 2 | wrong usage |
| 3 | `audit verify`: the chain is intact, but the log was never sealed |

`run` gives 0 if the command came to its end, even if the command itself failed. Its own exit code is printed.

## Inside the sandbox

A command runs as `sh -c` without root, in `/tmp`. The image has `curl` and Python 3.12. The variables that name the proxy and
its CA certificate are set, and `curl` uses them by itself. Output is kept up to 1 MiB, with errors mixed in. Nothing in the
sandbox outlives the run.

## Files

| Place | Content |
|---|---|
| `~/.red-totems/trust/` | one file for each trusted key |
| `~/.red-totems/lab/` | the lab's throwaway certificates |
| `runs/<engagement id>-<start>/` | the audit log and its seal |

`RED_TOTEMS_HOME` names another folder instead of `~/.red-totems`. It moves the trust list; it does not switch anything off.

## Reasons for a refusal

Errors are printed as `refused: <reason>: <detail>`. The reason is stable, the detail is for people.

| Reason | Meaning |
|---|---|
| `manifest_unreadable`, `manifest_invalid`, `unknown_field` | the manifest cannot be read, or breaks a rule of its [format](manifest.md) |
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

A run that has started reports `ended: <reason>` instead: see [how a run ends](architecture.md#5-how-a-run-ends).

If a second run is started while one is active, it ends with `proxy_failed` and Docker's message `Address already in use`. The
first run goes on.
