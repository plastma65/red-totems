# Third-party libraries

Installed as dependencies, not copied into this repository. Licences read from each package's metadata.

| Library | Licence | Used for |
|---|---|---|
| cryptography | Apache-2.0 OR BSD-3-Clause | Ed25519 signatures and key files |
| cffi, pycparser | MIT-0, BSD-3-Clause | needed by cryptography |
| tzdata | Apache-2.0 | time zone data on systems without it |
| anthropic | Apache-2.0 | the Claude API; optional (`claude-api`), and in tests |
| anyio, docstring-parser, jiter, pydantic, pydantic-core, annotated-types, typing-inspection, truststore | MIT | needed by anthropic |
| httpx2, httpcore2, idna | BSD-3-Clause | needed by anthropic |
| h11 | MIT | needed by anthropic |
| opentelemetry-api | Apache-2.0 | needed by anthropic |
| sniffio | MIT OR Apache-2.0 | needed by anthropic |
| typing-extensions | PSF-2.0 | needed by anthropic |
| pytest | MIT | tests only |
| hypothesis | MPL-2.0 | tests only |

The Claude Code backend starts a program that the user installed. It is Anthropic's, under their own terms, and is neither
included nor installed by `red-totems`. The same goes for Ollama and its models.

## In the container images

`red-totems` builds these images on the user's machine, on first use. The repository contains only the recipes in
`src/red_totems/images`, and no image is distributed. Anyone who does distribute one takes on the terms below.

The proxy's image. Exact versions are in `src/red_totems/images/proxy/requirements.txt`. Licences read from the metadata of
the installed packages and the component lists inside the two Rust packages:

| Library | Licence | Used for |
|---|---|---|
| mitmproxy, mitmproxy_rs, mitmproxy_linux | MIT | the proxy |
| ldap3 | LGPL-3.0 | needed by mitmproxy, not used here |
| urwid | LGPL-2.1-only | needed by mitmproxy, not used here |
| certifi | MPL-2.0 | needed by mitmproxy |
| publicsuffix2 | MIT and MPL-2.0 | needed by mitmproxy |
| the others in that file | MIT, BSD, Apache-2.0, PSF-2.0 | needed by mitmproxy |

None of them has to be taken under the GPL or AGPL.

All images start from `python:3.12-slim`: Python (PSF-2.0) on Debian. Debian contains GPL programs such as bash and
coreutils, which run as separate programs and are not part of `red-totems`. The sandbox's image adds curl (curl licence)
and ca-certificates (MPL-2.0 and GPL-2.0-or-later) from Debian.
