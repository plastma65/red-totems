# Threat model

## What is protected

1. **Systems outside the engagement.** Nothing the agent does may reach them.
2. **The target**, from changes and load that its owner did not agree to.
3. **The record** of what was decided.
4. **The operator's machine and keys.**

## Who is not trusted

| Party | Assumed to be able to |
|---|---|
| The agent, meaning any command in the sandbox | run any code there, and send any bytes to the proxy |
| The target | answer with anything, including text that tries to steer the agent |
| Name servers | give any answer, and another one each time |
| Whoever writes a manifest | claim any identity and any scope |

Trusted: the operator, the operator's machine, Docker, the kernel, `mitmproxy`, and the approver whose key was compared
over another channel.

## Threats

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

## Limits by design

- **The harness does not promise harmless tests.** Use staging systems.
- **A signature is not proof of ownership.** It shows that the holder of a key approved the manifest.
- **The log is not a recording** of the traffic, and covers only what reached the proxy.
- **A container is not a virtual machine.**

## With the agent (planned, M3)

The model's key stays with the controller, and enters no container, log or transcript. What a target returns is marked as
data for the model. That helps, but nothing relies on it: the controls above hold for any command, whoever wrote it.
