# Documentation

These documents describe the code as it is after milestone M2. Anything that does not exist yet is marked **planned**.
Why things are the way they are, and what comes next, is in [PLAN.md](../PLAN.md).

| Document | Read it to find out |
|---|---|
| [Specification](specification.md) | what the tool must do, who uses it, and which test shows each requirement |
| [Architecture](architecture.md) | the parts, the trust boundaries, and what happens during a run |
| [Manifest reference](manifest.md) | every field of an engagement manifest, and how it is signed |
| [Proxy reference](proxy.md) | how a request is judged, every refusal reason, and what is changed before sending |
| [Audit log reference](audit-log.md) | the format of the log and its seal, and what verifying them proves |
| [Command reference](cli.md) | commands, files, exit codes and error reasons |
| [Threat model](threat-model.md) | what is protected, from whom, and what is not |
| [Testing](testing.md) | the test sets, what they cover, and what has not been tested |

If a document and the code disagree, the code is what runs, and the document has a bug.

## Diagrams

Sequence, activity and structure diagrams are written in Mermaid, which GitHub draws by itself. Mermaid has no use-case
diagram, so that one is written in PlantUML: the source is
[diagrams/use-cases.puml](diagrams/use-cases.puml), and `diagrams/use-cases.svg` is drawn from it, with
a white background added so that it can be read on a dark page. Draw it again after changing the source.

## Code map

```
python tools/code_graph.py
```

writes `code-graph.html`, a page that shows every module and function, who calls whom, which test code calls what, and what a
change could affect. It is made on your machine from the source, without running it, and loads nothing from the internet. The
file is not kept in the repository, so that it cannot be out of date. It holds the whole source of the package.
