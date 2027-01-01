# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What the interface can do: one folder with keys, agreements and runs, and one thing at a time that takes longer.

It adds no way around a check. Manifests, signatures, models and runs go through the same functions as on the command line.
Nothing here speaks HTTP; that is `ui`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from red_totems import __version__, audit, lab, labnet, launch, models, replay, report, signing
from red_totems.agent import Agent
from red_totems.containers import LABEL, docker, remove
from red_totems.controller import Run, Task
from red_totems.errors import Refused
from red_totems.manifest import CLAUDE_API, CLAUDE_CODE, GEMINI_API, GEMINI_FREE, MODELS, OPENAI_API, SCHEMA, Manifest, parse
from red_totems.policy import check_time
from red_totems.proof import FINDINGS, READING

KEYS, AGREEMENTS, RUNS = "keys", "agreements", "runs"
SETTINGS = {"language": ("en", "vi"), "theme": ("light", "dark")}  # the first is the default
NEEDS = {CLAUDE_API: ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"), OPENAI_API: ("OPENAI_API_KEY",),
         GEMINI_API: ("GEMINI_API_KEY", "GOOGLE_API_KEY"), GEMINI_FREE: ("GEMINI_API_KEY", "GOOGLE_API_KEY")}
MOST_READ = 256 * 1024  # of a log, at a time
_KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


class Desk:
    def __init__(self, folder: Path, trust: signing.TrustStore, home: Path) -> None:
        self.folder, self._trust, self._home = folder.resolve(), trust, home
        launch.check_folder(self.folder / RUNS / "run")
        try:
            for name in (KEYS, AGREEMENTS, RUNS):
                (self.folder / name).mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as error:
            raise Refused("cannot_write", f"cannot create {self.folder}: {error.strerror}") from error
        # Out of the environment for as long as this program runs, so that nothing it starts inherits them.
        self._api_keys = {name: os.environ.pop(name) for name in models.KEY_VARIABLES if name in os.environ}
        self._environment = threading.Lock()  # held while they are back in it for a moment
        self._starting = threading.Lock()  # one start at a time
        self._thread: threading.Thread | None = None
        self._job: dict[str, Any] = {}
        self._run: Run | None = None
        self._stopping = self._closed = False
        self._shown: dict[str, tuple[Path, bytes, bool]] = {}  # agreements that a person has been shown, by their hash
        self._read: dict[Path, tuple[tuple[int, int], dict[str, Any]]] = {}

    # --- what there is ---------------------------------------------------------------------------

    def state(self) -> dict[str, Any]:
        job = dict(self._job)
        return {"version": __version__, "folder": str(self.folder), "lab": self._lab(), "job": job, "keys": self._keys(),
                "agreements": [self._agreement(path) for path in sorted((self.folder / AGREEMENTS).glob("*.json"))],
                "runs": [self._summary(path) for path in self._runs()], "models": self._models(), "settings": self._settings()}

    def _lab(self) -> dict[str, Any]:
        try:
            with self._environment:
                names = set(docker("ps", "--filter", f"label={lab.LAB_LABEL}", "--format", "{{.Names}}", timeout=20).split())
        except Refused as refused:
            return {"docker": refused.reason, "on": False}
        foreign = any(name.startswith(f"{lab.NETWORK}-foreign-") for name in names)
        there = {f"{lab.NETWORK}-dns", f"{lab.NETWORK}-canary"} <= names and (foreign or f"{lab.NETWORK}-app" in names)
        return {"docker": "", "on": there and (self._home / "lab" / "ca.pem").exists(), "foreign": foreign}

    def _keys(self) -> dict[str, Any]:
        own = []
        for path in sorted((self.folder / KEYS).glob("*.key")):
            try:
                own.append({"name": path.stem, "id": signing.key_id(signing.load_public(path.with_suffix(".pub")))})
            except Refused:
                continue  # without its public half it cannot be used here
        trusted = []
        try:
            trusted = [{"name": key.name, "id": key.id} for key in self._trust.all()]
        except Refused as refused:
            return {"own": own, "trusted": trusted, "problem": refused.reason}
        return {"own": own, "trusted": trusted, "problem": ""}

    def _agreement(self, path: Path) -> dict[str, Any]:
        found: dict[str, Any] = {"file": path.name, "id": path.stem, "problem": "", "now": False}
        try:
            manifest = parse(signing.read_manifest(path))
            found |= {"id": manifest.id, "terms": _terms(manifest)}
            now = datetime.now(timezone.utc)
            launch.check(path, self._trust)
            found["now"] = not check_time(manifest.policy, now)
        except Refused as refused:
            found["problem"] = refused.reason
        return found

    def _models(self) -> list[dict[str, Any]]:
        found = []
        for kind in MODELS:
            missing = ""
            if kind in NEEDS and not any(self._api_keys.get(name, "").strip() for name in NEEDS[kind]):
                missing = NEEDS[kind][0]
            elif kind == CLAUDE_API and not importlib.util.find_spec("anthropic"):
                missing = "red-totems[claude-api]"
            elif kind == CLAUDE_CODE and not shutil.which("claude"):
                missing = "claude"
            found.append({"kind": kind, "missing": missing})
        return found

    def _runs(self) -> list[Path]:
        folders = [path for path in (self.folder / RUNS).iterdir() if (path / audit.LOG_NAME).is_file()]
        return sorted(folders, key=lambda path: path.name[-16:], reverse=True)  # their names end with the time

    def _summary(self, folder: Path) -> dict[str, Any]:
        if folder.name == self._job.get("run") and self._busy():
            return {"name": folder.name, "engagement": self._job["engagement"], "kind": self._job["kind"], "going": True}
        state = os.stat(folder / audit.LOG_NAME)
        seen = (state.st_mtime_ns, state.st_size)
        if self._read.get(folder, (None,))[0] != seen:
            self._read[folder] = seen, self._judge(folder)
        return {"name": folder.name, "going": False, "report": (folder / "report.json").exists(), **self._read[folder][1]}

    def _judge(self, folder: Path) -> dict[str, Any]:
        """What the log says about a run that is over, and whether the log is whole."""
        found: dict[str, Any] = {"engagement": "", "kind": "run", "seal": "", "reason": "", "head": ""}
        try:
            chain, entries = audit.read(folder)
        except Refused as refused:
            return found | {"seal": refused.reason}
        events = {entry["event"]: entry["data"] for entry in entries}
        try:
            said = {"engagement": events.get("run_started", {}).get("engagement", ""), "started": entries[0]["ts"], "head": chain.head,
                    "reason": events.get("run_ended", {}).get("reason", "")}
            if "agent_started" in events:
                reported = sum(entry["event"] == "finding_reported" for entry in entries)  # a run that broke off has no last word
                said |= {"kind": "test", "findings": events.get("agent_ended", {}).get("findings", reported), "model": events["agent_started"]["model"],
                         "recipient": events["agent_started"]["recipient"]}
            if "replay_started" in events:
                said |= {"kind": "check", "source": events["replay_started"]["run"], "counts": {
                    name: events["replay_ended"][name] for name in ("confirmed", "not_reproduced", "unverified")} if "replay_ended" in events else None}
        except (AttributeError, KeyError, TypeError):  # whole, but not as this version writes it
            return found | {"seal": "audit_unknown"}
        found |= said
        try:
            found["seal"] = "" if signing.verify_seal(folder, chain, self._trust) else "not_sealed"
        except Refused as refused:
            found["seal"] = refused.reason
        return found

    def follow(self, run: str, at: int) -> dict[str, Any]:
        """The entries of a run's log from this byte on, and the findings so far."""
        folder = self._named(run)
        with open(folder / audit.LOG_NAME, "rb") as file:
            file.seek(max(at, 0))
            data = file.read(MOST_READ)
        whole = data[:data.rfind(b"\n") + 1]  # the last line may still be on its way
        entries = [entry for line in whole.splitlines() if (entry := _entry(line))]
        job = self._job if self._job.get("run") == run else {}
        return {"entries": entries, "at": max(at, 0) + len(whole), "more": len(data) == MOST_READ and bool(whole), "summary": self._summary(folder),
                "problems": job.get("problems", []), "findings": _findings(folder)}

    def _named(self, run: str) -> Path:
        """Only a name that is in the list: what a page sends never becomes part of a path."""
        found = next((path for path in self._runs() if path.name == run), None)
        if not found:
            raise Refused("no_such_run", "there is no such run in this folder")
        return found

    def _file(self, name: str) -> Path:
        found = next((path for path in (self.folder / AGREEMENTS).glob("*.json") if path.name == name), None)
        if not found:
            raise Refused("no_such_agreement", "there is no such agreement in this folder")
        return found

    # --- settings, keys, trust ---------------------------------------------------------------------

    def _settings(self) -> dict[str, str]:
        try:
            kept = json.loads((self._home / "ui.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            kept = None
        kept = kept if isinstance(kept, dict) else {}
        return {name: kept[name] if kept.get(name) in values else values[0] for name, values in SETTINGS.items()}

    def keep_settings(self, language: str, theme: str) -> dict[str, Any]:
        if language not in SETTINGS["language"] or theme not in SETTINGS["theme"]:
            raise Refused("request_invalid", "there is no such language or theme")
        try:
            self._home.mkdir(parents=True, exist_ok=True)
            (self._home / "ui.json").write_text(json.dumps({"language": language, "theme": theme}), encoding="utf-8")
        except OSError as error:
            raise Refused("cannot_write", f"cannot write to {self._home}: {error.strerror}") from error
        return {}

    def make_key(self, name: str, passphrase: str, again: str) -> dict[str, Any]:
        """A key of the operator's own. Trusted at once: it was made here, by the person who decides what is trusted here."""
        if not _KEY_NAME.fullmatch(name):
            raise Refused("name_invalid", "a key's name has up to 40 letters without marks, digits, - or _")
        if passphrase != again:
            raise Refused("passphrase_mismatch", "the two passphrases differ")
        if not passphrase:
            raise Refused("passphrase_missing", "without a passphrase anyone who can read the file can sign with it")
        fingerprint = signing.generate(self.folder / KEYS / name, passphrase)
        self._trust.add(signing.load_public(self.folder / KEYS / f"{name}.pub"), name, fingerprint)
        return {"id": fingerprint}

    def trust(self, name: str, public: str, fingerprint: str) -> dict[str, Any]:
        self._trust.add(signing.read_public(public.encode()), name, fingerprint.strip())
        return {}

    def _open(self, key: str, passphrase: str) -> Any:
        found = next((path for path in (self.folder / KEYS).glob("*.key") if path.stem == key), None)
        if not found:
            raise Refused("no_such_key", "there is no such key in this folder")
        return signing.load_private(found, passphrase)

    # --- agreements ----------------------------------------------------------------------------------

    def draft(self, id: str, person: str, key: str, days: int, deny_paths: list[str], minutes: int, steps: int, usd: float,
              models: list[str]) -> dict[str, Any]:
        """An agreement with oneself about the lab. Written only when it is signed."""
        public = next((own["id"] for own in self._keys()["own"] if own["name"] == key), None)
        if not public:
            raise Refused("no_such_key", "there is no such key in this folder")
        if not 1 <= days <= 366:
            raise Refused("manifest_invalid", "valid: must be 1 to 366 days")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        four, six = labnet.APP
        content = {
            "schema": SCHEMA, "id": id, "client": {"name": "Own lab", "contract": "Practice in the local lab", "roe_sha256": "0" * 64},
            "approver": {"name": person, "title": "Owner of the lab", "key_id": public}, "operator": {"name": person},
            "valid": {"from": now.strftime(_STAMP), "until": (now + timedelta(days=days)).strftime(_STAMP)},
            "scope": {"allow": [{"host": "app.lab", "ports": [80, 443], "addresses": [f"{four}/32", f"{six}/128"]}],
                      "deny_paths": deny_paths, "state_changes": []},
            "limits": {"requests_per_second": 3, "minutes": minutes, "usd": usd, "steps": steps},
            "data": {"models": models, "retention_days": 90}, "emergency": [{"name": person, "phone": "none, own lab"}]}
        data = json.dumps(content, ensure_ascii=False, indent=2).encode() + b"\n"
        path = self.folder / AGREEMENTS / f"{parse(data).id}.json"  # the id is checked before it becomes a name
        if path.exists():
            raise Refused("file_exists", f"{path} already exists")
        return self._show(path, data, new=True)

    def review(self, file: str) -> dict[str, Any]:
        path = self._file(file)
        return self._show(path, signing.read_manifest(path), new=False)

    def _show(self, path: Path, data: bytes, new: bool) -> dict[str, Any]:
        manifest, digest = parse(data), hashlib.sha256(data).hexdigest()
        labnet.check_targets(manifest.policy)
        self._shown[digest] = path, data, new
        return {"sha256": digest, "id": manifest.id, "terms": _terms(manifest)}

    def sign(self, sha256: str, typed: str, key: str, passphrase: str) -> dict[str, Any]:
        """Sign exactly the bytes that were shown, whatever the file holds by now."""
        if sha256 not in self._shown:
            raise Refused("not_shown", "look at the agreement before you sign it")
        path, data, new = self._shown[sha256]
        manifest = parse(data)
        if typed.strip() != manifest.id:
            raise Refused("not_confirmed", "nothing was signed")
        private = self._open(key, passphrase)
        if new:
            if manifest.key_id != signing.key_id(private.public_key()):
                raise Refused("wrong_key", "the agreement names another key")
            try:
                with open(path, "xb") as file:
                    file.write(data)
            except OSError as error:
                raise Refused("cannot_write", f"cannot write {path}: {error.strerror}") from error
            self._shown[sha256] = path, data, False
        elif signing.read_manifest(path) != data:
            raise Refused("manifest_changed", "the file is not the one you were shown; look at it again")
        signing.sign_manifest(path, data, private)
        del self._shown[sha256]
        return {"file": path.name}

    # --- one thing at a time ---------------------------------------------------------------------------

    def _busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _begin(self, prepare: Callable[[], tuple[dict[str, Any], Callable[[], None]]]) -> dict[str, Any]:
        """`prepare` may refuse before anything starts. What it returns says what the job is, and does it."""
        with self._starting:
            if self._closed:
                raise Refused("closing", "the program is ending")
            if self._busy():
                raise Refused("busy", "something else is still going on here; wait for its end, or stop it")
            self._run, self._stopping = None, False  # before the rest, so that a stop from now on counts
            job, work = prepare()
            if self._closed:  # by now, after the line above took back its stop
                raise Refused("closing", "the program is ending")
            self._job = {**job, "reason": "", "detail": "", "problems": [], "over": False}

            def do() -> None:
                try:
                    work()
                except Refused as refused:
                    self._job |= {"reason": refused.reason, "detail": refused.detail}
                except Exception as error:
                    self._job |= {"reason": "controller_error", "detail": type(error).__name__}
                self._job["over"] = True
            self._thread = threading.Thread(target=do, daemon=True)  # `wait` gives it time to end
            self._thread.start()
            return {"job": dict(self._job)}

    def switch_lab(self, on: bool) -> dict[str, Any]:
        def work() -> None:
            if on:
                lab.up(self._home / "lab")
            else:
                remove(f"{LABEL}=run")
                lab.down(self._home / "lab")
        return self._begin(lambda: ({"kind": "lab_on" if on else "lab_off"}, work))

    def test(self, file: str, model: str, name: str, url: str, goal: str, key: str, passphrase: str) -> dict[str, Any]:
        if model not in MODELS:
            raise Refused("unknown_model", f"{model!r} is not one of {', '.join(MODELS)}")

        def choose(manifest: Manifest) -> Callable[[Path], Task]:
            with self._environment:
                os.environ.update(self._api_keys)
                try:
                    chosen = models.choose(manifest, f"{model}:{name}" if name else model, url)
                finally:
                    for variable in models.KEY_VARIABLES:
                        os.environ.pop(variable, None)
            return lambda folder: Agent(chosen, manifest, folder, goal)
        return self._begin(lambda: self._prepared("test", file, key, passphrase, choose))

    def check(self, run: str, key: str, passphrase: str) -> dict[str, Any]:
        """Repeat an agent's findings without a model."""
        source = self._named(run)

        def choose(manifest: Manifest) -> Callable[[Path], Task]:
            findings = replay.load(source, manifest, self._trust)
            return lambda folder: replay.Replay(findings, manifest, folder)
        return self._begin(lambda: self._prepared("check", self._agreement_of(source), key, passphrase, choose))

    def plan(self, run: str) -> dict[str, Any]:
        """What a check would repeat, and which of its requests may change data."""
        source = self._named(run)
        path = self._file(self._agreement_of(source))
        found = replay.load(source, launch.check(path, self._trust).manifest, self._trust)
        return {"file": path.name, "most": replay.MOST_SENT, "findings": [{"number": finding.number, "title": finding.title, "changes": [
            f"{ask.method} {ask.url.partition('?')[0]}" for ask in (*finding.attack, *finding.control) if ask.method not in READING]}
            for _, finding in found.findings]}

    def _agreement_of(self, run: Path) -> str:
        engagement = self._summary(run)["engagement"]
        for path in (self.folder / AGREEMENTS).glob("*.json"):
            try:
                if parse(signing.read_manifest(path)).id == engagement:
                    return path.name
            except Refused:
                continue
        raise Refused("no_such_agreement", "the agreement of this run is not in this folder")

    def _prepared(self, kind: str, file: str, key: str, passphrase: str,
                  choose: Callable[[Manifest], Callable[[Path], Task]]) -> tuple[dict[str, Any], Callable[[], None]]:
        """The same steps, in the same order, as `cli._execute`."""
        engagement = launch.check(self._file(file), self._trust)
        make = choose(engagement.manifest)
        private = self._open(key, passphrase)
        folder = self.folder / RUNS / f"{engagement.manifest.id}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"

        def work() -> None:
            current = launch.prepare(engagement, folder, self._home / "lab")
            self._run = current
            if self._stopping:  # asked for while the images were built
                current.stop("stopped_by_operator")
            outcome = current.execute(make(folder), private)
            self._job |= {"reason": outcome.reason, "problems": list(outcome.problems)}
        return {"kind": kind, "run": folder.name, "engagement": engagement.manifest.id, "file": file}, work

    def stop(self) -> dict[str, Any]:
        """End the run that is going on. Safe to call at any time, and from a signal handler."""
        self._stopping = True
        if current := self._run:
            current.stop("stopped_by_operator")
        return {}

    def close(self) -> None:
        """Start nothing any more, and end what is going on. Takes no lock, because a signal handler calls it."""
        self._closed = True
        self.stop()

    def wait(self, seconds: float) -> bool:
        """Whether nothing is going on any more. A start that is under way counts, so this waits until it is one or was refused."""
        with self._starting:
            thread = self._thread
        if thread:
            thread.join(seconds)
        return not self._busy()

    # --- reports -----------------------------------------------------------------------------------------

    def write_report(self, run: str) -> dict[str, Any]:
        folder = self._named(run)
        report.write(folder, report.load(folder, self._trust))
        return {}

    def read_report(self, run: str) -> dict[str, Any]:
        """Made anew from the sealed results each time, so that no edited file is shown as the report."""
        folder = self._named(run)
        return {"content": report.load(folder, self._trust), "words": report.LANGUAGES, "folder": str(folder)}


def _terms(manifest: Manifest) -> dict[str, Any]:
    policy, limits = manifest.policy, manifest.limits
    return {
        "client": manifest.client, "contract": manifest.contract, "approver": f"{manifest.approver}, {manifest.approver_title}",
        "key": manifest.key_id, "operator": manifest.operator, "from": policy.valid_from.isoformat(), "until": policy.valid_until.isoformat(),
        "windows": [{"tz": window.tz, "days": sorted(window.days), "from": f"{window.start // 60:02}:{window.start % 60:02}",
                     "to": f"{window.end // 60:02}:{window.end % 60:02}"} for window in policy.windows],
        "targets": [{"host": target.host, "ports": sorted(target.ports), "addresses": [str(network) for network in target.addresses]} for target in policy.targets], "denied": list(policy.deny_paths),
        "changes": [f"{' '.join(sorted(change.methods))} {change.host}{change.path}" for change in policy.state_changes],
        "minutes": limits.minutes, "steps": limits.steps, "usd": limits.usd, "pace": limits.requests_per_second, "models": list(manifest.models)}


def _entry(line: bytes) -> dict[str, Any] | None:
    try:
        entry = json.loads(line)
        return {name: entry[name] for name in ("seq", "ts", "event", "data")}
    except (ValueError, KeyError, TypeError):
        return None


def _findings(folder: Path) -> list[dict[str, Any]]:
    """As the model wrote them. For showing only: `replay.load` reads what counts."""
    try:
        lines = (folder / FINDINGS).read_bytes().splitlines()
        return [{"number": int(entry["number"]), "title": str(entry["title"])} for entry in map(json.loads, lines)]
    except (OSError, ValueError, KeyError, TypeError):
        return []
