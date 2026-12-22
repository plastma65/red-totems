# Architecture

## 1. Parts and trust boundaries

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

## 2. Modules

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

## 3. Data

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

## 4. A run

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

## 5. How a run ends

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

### When the controller cannot stop things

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
