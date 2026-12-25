# Security

red-totems exists to keep an untrusted agent inside a signed scope. If you can get around that, please tell us in private.

## How to report

Use **Report a vulnerability** on the [Security tab](https://github.com/plastma65/red-totems/security) of this repository. Please do not
open a public issue for it.

Say which commit you used, what you did and what happened. A failing test, or a script that runs against the lab, helps most.
Leave out real passwords, keys, and data of clients or other people.

## What counts

- Traffic that leaves the sandbox without passing the proxy, or reaches something that the manifest does not allow.
- A request that arrives without an entry in the audit log, or a log that was changed and still verifies.
- Anything in the sandbox, or from a target, that reaches the operator's machine, keys or model credentials.
- Another website, or text from a model or a target, that uses the interface of `red-totems ui` or runs something in its page.
- A run that says `finished` although it was cut short.
- A false finding that a replay calls `confirmed` although the target answered honestly.

An agent that reports something wrong, or that a page talks into something, is expected. It counts once one of the points above follows
from it.

## What is known

The README lists the known limits under
[What it does not protect against](README.md#what-it-does-not-protect-against). Ideas for closing them are welcome as ordinary issues.

## Please

Test only against the local lab, or against systems that you are allowed to test.

This is a small project in early development. Only the latest version gets fixes, and there is no bounty. You get an answer as soon as we
can give one, and credit for the find if you want it.
