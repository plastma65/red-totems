# Testing

| Set | Command | Needs | Covers |
|---|---|---|---|
| Unit | `python -m pytest -m "not docker"` | Python | policy, manifest, signing, audit log, lease, controller with fake containers, command line |
| Proxy | `python -m pytest -m docker tests/test_proxy_docker.py` | Docker | the real proxy code with the real `mitmproxy`, in a container without a network |
| End to end | `python -m pytest -m docker tests/test_run_docker.py` | Docker | whole runs against the lab |

The unit tests use no network, no Docker and no paid model. The end-to-end tests replace a lab that is running and stop every
other run on the machine. The two Docker sets can run at the same time.

## How safety claims are tested

- **The canary.** It is reachable from the proxy's network, has a valid certificate for every lab name, and records every
  contact. After the end-to-end tests it must have none.
- **Control cases.** Each important test has a counterpart in which the control is missing and the attack succeeds. This
  shows that the test would notice a failure. Examples: without the pinned address the canary is reached; with the client's
  own framing the hidden request arrives; from the lab's network the same probe does reach the canary.
- **Generated input.** Hypothesis combines disguises of a path and searches for one that slips past a rule.
- **Real interruptions.** The controller is killed, frozen and interrupted while requests are being sent, and the time of the
  last request that reached the app is measured.

[The specification](specification.md#3-requirements) names the tests for each requirement.

## Results for commit `4734f22`, 2026-12-22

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

## Not tested

- macOS
- Docker versions other than 29.8.2 and the one on GitHub's Ubuntu machines
- flaws in Docker, the kernel or `mitmproxy` themselves
- any target other than the lab, which the code refuses
- an outside review, which M6 requires
