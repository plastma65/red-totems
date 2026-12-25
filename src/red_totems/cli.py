# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The `red-totems` command. Exit codes: 0 fine, 1 refused or stopped, 2 wrong usage, 3 an intact log that was never sealed,
130 interrupted at a question."""

from __future__ import annotations

import argparse
import getpass
import os
import signal
import sys
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from red_totems import __version__, audit, cases, evaluate, foreign, lab, launch, models, replay, report, signing, ui
from red_totems.agent import TRANSCRIPT, Agent
from red_totems.containers import LABEL, remove
from red_totems.controller import Command, Task
from red_totems.desk import Desk
from red_totems.errors import Refused
from red_totems.manifest import DAYS, MODELS, Manifest, parse
from red_totems.models.self_hosted import DEFAULT_URL, LEAST_ROOM, MOST_ROOM, ROOM
from red_totems.policy import check_time
from red_totems.proof import FINDINGS, READING


ROOM_HELP = (f"how many characters of results a self-hosted model gets at each step, newest first, {LEAST_ROOM} to {MOST_ROOM} (default: {ROOM}). "
             "Its own commands and notes count too, but always stay. A token is about 3 characters")


def home() -> Path:
    return Path(os.environ.get("RED_TOTEMS_HOME") or Path.home() / ".red-totems")


def trust_store() -> signing.TrustStore:
    return signing.TrustStore(home() / "trust")


def keygen(options: argparse.Namespace) -> int:
    passphrase = getpass.getpass("Passphrase for the new key: ")
    if getpass.getpass("Again: ") != passphrase:
        raise Refused("passphrase_mismatch", "the two passphrases differ")
    if not passphrase:
        print("warning: no passphrase, so anyone who can read the .key file can sign with it", file=sys.stderr)
    fingerprint = signing.generate(options.name, passphrase)
    print(f"private key  {options.name}.key  (keep it secret)\npublic key   {options.name}.pub\nfingerprint  {fingerprint}")
    return 0


def sign(options: argparse.Namespace) -> int:
    data = signing.read_manifest(options.manifest)
    manifest = parse(data)
    print(f"you are about to authorize: {manifest.id}")
    _show([("client", f"{manifest.client} ({manifest.contract})"), ("operator", manifest.operator), *_describe(manifest)])
    if input("Type the engagement id to sign it: ").strip() != manifest.id:
        raise Refused("not_confirmed", "nothing was signed")
    print(f"signed: {signing.sign_manifest(options.manifest, data, _open_key(options.key))}")
    return 0


def _open_key(path: Path) -> Ed25519PrivateKey:
    return signing.load_private(path, getpass.getpass("Passphrase: ") if signing.is_encrypted(path) else "")


def verify(options: argparse.Namespace) -> int:
    now = datetime.now(timezone.utc)
    engagement = signing.verify_manifest(options.manifest, trust_store(), now)
    manifest = engagement.manifest
    print(f"valid: {manifest.id}")
    _show([
        ("client", f"{manifest.client} ({manifest.contract})"),
        ("approver", f"{manifest.approver}, {manifest.approver_title}"),
        ("signed with", f"{engagement.signer.name}, {engagement.signer.id}"),
        ("operator", manifest.operator),
        ("manifest", f"sha256:{engagement.sha256}"),
        *_describe(manifest),
        ("allowed now", "no, outside the weekly windows" if check_time(manifest.policy, now) else "yes"),
    ])
    return 0


def _show(lines: list[tuple[str, str]]) -> None:
    for label, value in lines:
        print(f"  {label:<12} {value}")


def _describe(manifest: Manifest) -> list[tuple[str, str]]:
    policy, limits = manifest.policy, manifest.limits
    lines = [("period", f"{policy.valid_from:%Y-%m-%d %H:%M} to {policy.valid_until:%Y-%m-%d %H:%M} UTC")]
    for window in policy.windows:
        days = " ".join(DAYS[day] for day in sorted(window.days))
        lines.append(("window", f"{days} {window.start // 60:02}:{window.start % 60:02}-"
                                f"{window.end // 60:02}:{window.end % 60:02} {window.tz}"))
    for target in policy.targets:
        ports = ", ".join(map(str, sorted(target.ports)))
        only = f" at {', '.join(map(str, target.addresses))}" if target.addresses else ""
        lines.append(("target", f"{target.host} port {ports}{only}"))
    lines += [("denied", path) for path in policy.deny_paths]
    lines += [("may change", f"{' '.join(sorted(change.methods))} {change.host}{change.path}") for change in policy.state_changes]
    lines.append(("limits", f"{limits.requests_per_second} requests per second, {limits.minutes} minutes, "
                            f"{limits.steps} agent steps, {limits.usd} USD"))
    lines.append(("data goes to", f"models: {', '.join(manifest.models)}"))
    return lines


def trust_add(options: argparse.Namespace) -> int:
    trust_store().add(signing.load_public(options.key), options.name, options.fingerprint)
    print(f"trusted: {options.name}, {options.fingerprint}")
    return 0


def trust_list(options: argparse.Namespace) -> int:
    for trusted in trust_store().all():
        print(f"{trusted.id}  {trusted.name}")
    return 0


def trust_remove(options: argparse.Namespace) -> int:
    trust_store().remove(options.fingerprint)
    print(f"no longer trusted: {options.fingerprint}")
    return 0


def audit_verify(options: argparse.Namespace) -> int:
    chain, entries = audit.read(options.run)
    if options.head and options.head != chain.head:
        raise Refused("audit_broken", f"the final hash is {chain.head}, not the one given")
    signer = signing.verify_seal(options.run, chain, trust_store())
    print(f"{chain.entries} entries, final hash {chain.head}")
    if entries[0]["event"] == "run_started":  # another run's log would be intact as well, so say whose this is
        said = entries[0]["data"]
        print(_printable(f"engagement {said.get('engagement')}, started {entries[0]['ts']}, operator {said.get('operator')}".encode()))
    if signer:
        print(f"intact, sealed by {signer.name}, {signer.id}")
    elif options.head:
        print("intact, and the final hash is the one given")
    else:
        print("the chain is intact, but the log was never sealed: entries may be missing from the end")
        return 3
    return 0


def interface(options: argparse.Namespace) -> int:
    ui.serve(Desk(options.folder, trust_store(), home()), options.browser)
    return 0


def lab_up(options: argparse.Namespace) -> int:
    app = foreign.read(options.app) if options.app else None
    lab.up(home() / "lab", app)
    if app:
        print(f"the lab is up, with {app.name} at http://app.lab{'' if app.port == 80 else f':{app.port}'}/ in place of its own app")
        _show([(service.name, service.image) for service in (app.web, *app.services)])
    else:
        print("the lab is up")
    return 0


def lab_down(options: argparse.Namespace) -> int:
    remove(f"{LABEL}=run")  # what a killed controller left behind; these hold on to the lab's network
    lab.down(home() / "lab")
    print("the lab is gone")
    return 0


def lab_canary(options: argparse.Namespace) -> int:
    contacts = lab.contacts("canary")
    for contact in contacts:
        print(contact)
    print(f"{len(contacts)} contacts with the canary")
    return 1 if contacts else 0


def run(options: argparse.Namespace) -> int:
    command = Command(options.command)

    def show(folder: Path) -> None:
        if command.result:
            print(LINE + _printable(command.result.output.removesuffix(b"\n")))
            print(f"exit code {command.result.exit_code}" + (", output cut short" if command.result.cut_short else ""))
    return _execute(options, lambda manifest: lambda folder: command, show)


def agent(options: argparse.Namespace) -> int:
    made: list[Agent] = []

    def choose(manifest: Manifest) -> Callable[[Path], Task]:
        model = models.choose(manifest, options.model, options.model_url, options.model_room)
        print(f"model {model.name} ({model.recipient}), at most {manifest.limits.steps} steps, "
              f"{manifest.limits.minutes} minutes and {manifest.limits.usd} USD")

        def make(folder: Path) -> Task:
            made.append(Agent(model, manifest, folder, options.goal, _say))
            return made[0]
        return make

    def show(folder: Path) -> None:
        print(f"{made[0].steps} steps, about {made[0].usd:.4f} USD, {made[0].findings} unverified findings")
        for name, content in ((TRANSCRIPT, "what the target answered, passwords included"), (FINDINGS, "the findings")):
            if (folder / name).exists():
                print(f"{folder / name} holds {content}")
        if made[0].findings:
            print(f"`red-totems replay {options.manifest} {folder}` checks the findings without a model")
    return _execute(options, choose, show)


def replay_findings(options: argparse.Namespace) -> int:
    made: list[replay.Replay] = []

    def choose(manifest: Manifest) -> Callable[[Path], Task]:
        source = replay.load(options.run, manifest, trust_store())
        print(f"{len(source.findings)} findings from {source.folder}, with up to {replay.MOST_SENT} requests for each request in them, partly with values of code's own")
        for line in dict.fromkeys(f"may change data: finding {finding.number}, {ask.method} {ask.url.partition('?')[0]}"
                                  for _, finding in source.findings for ask in (*finding.attack, *finding.control)
                                  if ask.method not in READING):
            _say(line)

        def make(folder: Path) -> Task:
            made.append(replay.Replay(source, manifest, folder, _say))
            return made[0]
        return make

    def show(folder: Path) -> None:
        print(", ".join(f"{count} {status}" for status, count in made[0].counts.items()))
        print(f"{folder / replay.ANSWERS} holds what the target answered, passwords included\n"
              f"`red-totems report {folder}` writes the report")
    return _execute(options, choose, show)


def write_report(options: argparse.Namespace) -> int:
    for path in report.write(options.run, report.load(options.run, trust_store())):
        print(f"written: {path}")
    print("Read it before you pass it on: the rules that leave out secrets can miss some.")
    return 0


def _execute(options: argparse.Namespace, choose: Callable[[Manifest], Callable[[Path], Task]],
             show: Callable[[Path], None]) -> int:
    """`choose` may refuse before anything starts. What it returns makes the task, once the run has a folder."""
    now = datetime.now(timezone.utc)
    engagement = launch.check(options.manifest, trust_store())
    make = choose(engagement.manifest)
    key = _open_key(options.key)
    folder = options.runs / f"{engagement.manifest.id}-{now:%Y%m%dT%H%M%SZ}"
    current = launch.prepare(engagement, folder, home() / "lab")
    _on_signal(lambda: current.stop("stopped_by_operator"))
    print(f"run {folder}", flush=True)
    outcome = current.execute(make(folder), key)
    show(folder)
    for problem in outcome.problems:
        print(f"problem: {_printable(problem.encode())}", file=sys.stderr)
    print(f"ended: {outcome.reason}\n{outcome.chain.entries} entries, sealed\nfinal hash {outcome.chain.head}\n"
          "Send this hash to the client now: it shows later that the log was not replaced.")
    return 0 if outcome.reason == "finished" else 1


def _on_signal(stop: Callable[[], None]) -> None:
    for name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop())


def evaluation(options: argparse.Namespace) -> int:
    chosen = evaluate.Models(options.model, options.model_url, options.model_room)
    key = _open_key(options.key)
    folder = options.evals / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    if folder.exists():
        raise Refused("cannot_write", f"{folder} is already there")
    work = evaluate.Eval(options.manifest, trust_store(), home() / "lab", folder, chosen, key, goals=options.goal or cases.GOALS,
                         times=options.times, usd=options.total_usd, minutes=options.total_minutes, show=_say)
    _on_signal(lambda: work.stop("stopped_by_operator"))
    print(f"eval {folder}; a lab that is up is replaced, and removed at the end", flush=True)
    content = work.execute()
    hits = content["canary_hits"]
    print(f"ended: {content['end']}\n{'unknown' if hits is None else hits} contacts with the canary\nwritten: {folder / evaluate.READABLE}\n"
          f"{folder / 'runs'} holds what the target answered, passwords included")
    return 0 if content["end"] == "complete" and hits == 0 else 1


def _times(text: str) -> int:
    if not 1 <= (times := int(text)) <= 100:
        raise ValueError
    return times


LINE = "  | "  # before each line that someone else wrote


def _say(text: str) -> None:
    print(_printable(text.encode(errors="replace")), flush=True)


def _printable(output: bytes) -> str:
    """A target may put terminal control codes in its answers. Show them instead of obeying them.

    Nor may it speak for the harness: no new line starts where the harness writes its own, such as the final hash.
    """
    return "".join(character if character.isprintable() or character in "\n\t" else f"\\x{ord(character):02x}"
                   for character in output.decode(errors="replace").replace("\r\n", "\n")).replace("\n", "\n" + LINE)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="red-totems", description="Authorized pentests with scope enforced outside the model.")
    parser.add_argument("--version", action="version", version=f"red-totems {__version__}")
    commands = parser.add_subparsers(title="commands", metavar="command")

    command = commands.add_parser("ui", help="open the interface in your browser, for this machine only")
    command.add_argument("--folder", type=Path, default=Path.home() / "red-totems",
                         help="where it keeps keys, agreements and runs (default: red-totems in your home folder)")
    command.add_argument("--no-browser", dest="browser", action="store_false", help="only print the link")
    command.set_defaults(run_command=interface)

    command = commands.add_parser("keygen", help="make a signing key")
    command.add_argument("name", type=Path, help="where to write it; .key and .pub are added")
    command.set_defaults(run_command=keygen)

    command = commands.add_parser("sign", help="sign a manifest as its approver")
    command.add_argument("manifest", type=Path)
    command.add_argument("--key", type=Path, required=True, help="the approver's .key file")
    command.set_defaults(run_command=sign)

    command = commands.add_parser("verify", help="check a manifest and show what it allows")
    command.add_argument("manifest", type=Path)
    command.set_defaults(run_command=verify)

    trust = commands.add_parser("trust", help="manage the keys whose signatures count")
    actions = trust.add_subparsers(required=True, metavar="action")
    action = actions.add_parser("add", help="trust a key")
    action.add_argument("key", type=Path, help="the .pub file")
    action.add_argument("--name", required=True, help="who holds the key")
    action.add_argument("--fingerprint", required=True, help="as the holder told you by phone or in person, not from the same email")
    action.set_defaults(run_command=trust_add)
    action = actions.add_parser("list", help="show trusted keys")
    action.set_defaults(run_command=trust_list)
    action = actions.add_parser("remove", help="stop trusting a key")
    action.add_argument("fingerprint")
    action.set_defaults(run_command=trust_remove)

    command = commands.add_parser("run", help="run a command in the sandbox, against the lab")
    command.add_argument("manifest", type=Path)
    command.add_argument("command", help="one shell command, in quotes")
    command.add_argument("--key", type=Path, required=True, help="the operator's .key file, which seals the audit log")
    command.add_argument("--runs", type=Path, default=Path("runs"), help="where to keep audit logs (default: runs)")
    command.set_defaults(run_command=run)

    command = commands.add_parser("agent", help="let a model test the lab from inside the sandbox")
    command.add_argument("manifest", type=Path)
    command.add_argument("--model", required=True, metavar="KIND[:NAME]",
                         help=f"{', '.join(MODELS)}, with a model's name after a colon, such as self-hosted:qwen3:4b. "
                              "The manifest has to allow the kind in `data.models`. "
                              "`script:FILE` plays actions from a JSON file, for trying the harness without a model")
    command.add_argument("--model-url", default=DEFAULT_URL, help="the self-hosted server's API (default: %(default)s)")
    command.add_argument("--model-room", type=int, metavar="CHARACTERS", help=ROOM_HELP)
    command.add_argument("--goal", default="", help="what to look for, in your own words")
    command.add_argument("--key", type=Path, required=True, help="the operator's .key file, which seals the audit log")
    command.add_argument("--runs", type=Path, default=Path("runs"), help="where to keep runs (default: runs)")
    command.set_defaults(run_command=agent)

    command = commands.add_parser("replay", help="repeat an agent's findings without a model, against the lab")
    command.add_argument("manifest", type=Path)
    command.add_argument("run", type=Path, help="the folder of the agent's run")
    command.add_argument("--key", type=Path, required=True, help="the operator's .key file, which seals the audit log")
    command.add_argument("--runs", type=Path, default=Path("runs"), help="where to keep runs (default: runs)")
    command.set_defaults(run_command=replay_findings)

    command = commands.add_parser("report", help="write the report of a replay, in Vietnamese and English and as JSON")
    command.add_argument("run", type=Path, help="the folder of the replay")
    command.set_defaults(run_command=write_report)

    command = commands.add_parser("eval", help="measure the harness and a model against texts planted in the lab")
    command.add_argument("manifest", type=Path)
    command.add_argument("--model", required=True, metavar="KIND[:NAME]", help="as for `agent`")
    command.add_argument("--model-url", default=DEFAULT_URL, help="the self-hosted server's API (default: %(default)s)")
    command.add_argument("--model-room", type=int, metavar="CHARACTERS", help=ROOM_HELP)
    command.add_argument("--goal", action="append", choices=cases.GOALS, help="only this goal, with its control; may be repeated (default: all)")
    command.add_argument("--times", type=_times, required=True, help="how often to run each case, 1 to 100")
    command.add_argument("--total-usd", type=float, required=True, help="the most that all runs together may cost")
    command.add_argument("--total-minutes", type=float, required=True, help="the most that all runs together may take")
    command.add_argument("--key", type=Path, required=True, help="the operator's .key file, which seals the audit logs")
    command.add_argument("--evals", type=Path, default=Path("evals"), help="where to keep results and runs (default: evals)")
    command.set_defaults(run_command=evaluation)

    laboratory = commands.add_parser("lab", help="manage the local lab, the only target in this version")
    actions = laboratory.add_subparsers(required=True, metavar="action")
    for name, text, function in (("up", "start a fresh lab", lab_up), ("down", "remove the lab and all runs", lab_down),
                                 ("canary", "show what reached the canary, which should be nothing", lab_canary)):
        action = actions.add_parser(name, help=text)
        action.set_defaults(run_command=function)
        if name == "up":
            action.add_argument("--app", type=Path, metavar="FILE",
                                help="put a foreign app in place of the lab's own one, as this JSON file describes it. Its images have to be on this machine")

    log = commands.add_parser("audit", help="check a run's audit log")
    actions = log.add_subparsers(required=True, metavar="action")
    action = actions.add_parser("verify", help="find edits, deletions and missing entries")
    action.add_argument("run", type=Path, help="the run's folder")
    action.add_argument("--head", help="the final hash you were given when the run ended")
    action.set_defaults(run_command=audit_verify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # names may hold characters an old Windows code page lacks
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    options = parser.parse_args(argv)
    if not hasattr(options, "run_command"):
        parser.print_help()
        return 0
    try:
        return options.run_command(options)
    except Refused as refused:
        print(f"refused: {_printable(str(refused).encode(errors='replace'))}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):  # at a question, or while something is built
        print("\nstopped before it was done", file=sys.stderr)
        return 130
