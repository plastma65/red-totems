# Changelog

What each version brought, newest first. Versions follow [Semantic Versioning](https://semver.org). Before 1.0, a new minor version may
change commands, the manifest and the formats of files.

## Unreleased

- **On Windows, closing the terminal no longer breaks a run off.** It ends in order and its log is sealed, as with Ctrl-C. Before, Windows ended the program at once:
  traffic stopped with the lease, but the log stayed without a seal.
- `red-totems ui` names the highest limits, says where a severity score comes from, and shows how many findings a run had reported when it broke off.

## 0.1.0 (2027-01-02)

The first version. It works against the local lab only and refuses every other target.

- **Signed scope.** The client's approver signs which hosts, ports, addresses, methods and paths may be tested, when and how fast.
- **A sandbox with one way out.** The agent's commands run in a container whose only route is a proxy. The proxy checks every request
  against the signed manifest, and pins the address that it has checked.
- **A log that shows changes.** Every decision is written down before the request leaves, chained by hashes and sealed with the operator's key.
- **A lease.** If the controller stops, hangs or is killed, traffic ends within 6 seconds.
- **An agent with budgets** for time, money and steps, with a model that you host yourself, the API of Anthropic, OpenAI or Google,
  or your own Claude Code. Gemini models that can be had for free need a permission of their own, because Google may use what they get.
- **Findings repeated by code**, without a model, and reports in Vietnamese and English with CVSS v4.0.
- **Limits on what the proxy holds**, so that neither the sandbox nor a target can use up its memory. A run is `finished` only if both the
  sandbox and the proxy still run at the end.
- **`red-totems ui`**, an interface in the browser, in English and Vietnamese, light and dark: sign an agreement, turn the lab on, watch each
  request at the wall, check the findings, read the report.
- **`red-totems eval`**, which measures how a model behaves when the target tries to steer it.
- **A lab** with planted weaknesses, which can take another app in place of its own.

Not in this version: real targets, and a comparison with other tools. The README lists
[what it does not protect against](README.md#what-it-does-not-protect-against).
