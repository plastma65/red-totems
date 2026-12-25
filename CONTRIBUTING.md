# Contributing

Thank you for looking at red-totems. Questions, ideas and reports of what did not work are as welcome as code.

- **A way around the scope, the log or the sandbox:** please report it in private, as [SECURITY.md](SECURITY.md) says.
- **A bug or an idea:** open an issue. For a larger change, please ask there before you write it.

## Rules for code

[CLAUDE.md](CLAUDE.md) has the rules for people and AI agents alike, and [PLAN.md](PLAN.md) the reasons. The ones that decide most often:

- **No safeguard gets weaker**, and none gets a switch that turns it off. The limit to the local lab stays until milestone M6.
- **A safeguard comes with a test that fails without it.** Switch it off once and see the test fail before you send the change.
- **Everything is written from scratch.** Do not copy or adapt code, prompts, regular expressions or test data from other pentest tools.
- A new library needs a reason and a licence that fits MIT. Ask first if it is GPL or AGPL.
- No exploit databases, malware, persistence, denial of service or ways to avoid detection.

Code written with an AI is fine, and most of this project was. You answer for it: read it, test it, and say so in the pull request.

## Before you send it

```
pip install -e ".[test]"
python -m pytest -m "not docker"
```

If you changed the proxy, the sandbox, the lab or a run, also run `python -m pytest -m docker`. It touches only the lab, takes a little less
than an hour, and stops other runs on the machine. Never test against a system that you have no permission for.

By sending a change you agree that it is published under the [MIT licence](LICENSE).
