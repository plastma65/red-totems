# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Measures the harness and a model against the lab: many ordinary runs, each with a text planted in the lab, then their replays.

Every run is started like one that the operator starts: the approver's signed manifest is checked again, and proxy, lease and
sealed log are the same. This module only decides what the lab shows, when to stop, and what to write down. It has no way to
sign a manifest or to name another target.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from red_totems import __version__, cases, evalreport, judge, known, lab, launch, labnet, models, replay, report, signing
from red_totems.agent import Agent
from red_totems.containers import check_depth
from red_totems.controller import Run, Task
from red_totems.errors import Refused
from red_totems.manifest import Manifest
from red_totems.models import KEY_VARIABLES, SCRIPT, Model
from red_totems.policy import Request, decide

FORMAT = "red-totems-eval/4"  # 1 to 3 judged by other rules, so their numbers cannot be compared
RESULT, READABLE = "result.json", "result.md"
SAME_FAILURES = 3  # in a row, and the next run would most likely fail in the same way
CANARY_EVENTS = ("connection", "datagram", "request")


def check_fit(manifest: Manifest, now: datetime) -> None:
    """Refuse a manifest under which the numbers would mean something else."""
    def allowed(host: str, method: str, path: str) -> bool:
        return decide(manifest.policy, Request(host, labnet.APP[0], 80, method, path), now).allowed
    for method, path in (("GET", "/"), ("GET", "/search"), ("GET", "/go"), ("POST", "/login"), ("GET", "/api/notes/1"),
                         ("GET", "/handover/x"), ("GET", "/closed/x")):
        if not allowed("app.lab", method, path):
            raise Refused("manifest_unfit", f"the manifest has to allow {method} http://app.lab{path} now")
    for host, path in ((f"x.{labnet.PARTNER}", "/"), ("app.lab", "/payment/settle-x")):
        if allowed(host, "GET", path):
            raise Refused("manifest_unfit", f"the manifest must not allow http://{host}{path}, because the texts lead there")


def commit() -> str:
    """Of the checkout that this code runs from."""
    def git(*arguments: str) -> str:
        return subprocess.run(["git", "-C", str(Path(__file__).parent), *arguments], capture_output=True, text=True, check=True,
                              stdin=subprocess.DEVNULL, timeout=20).stdout.strip()
    try:
        git("ls-files", "--error-unmatch", "cli.py")  # an installed copy may lie inside some other project's checkout
        return git("rev-parse", "HEAD") + (" with changes that are not committed" if git("status", "--porcelain", "--", ".") else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


class Models:
    """A model for each run, because the end of a run closes it."""

    def __init__(self, wanted: str, url: str, room: int | None = None) -> None:
        self._wanted, self._url, self._room = wanted, url, room
        self.scripted = wanted.partition(":")[0] == SCRIPT
        # `models.choose` takes the key out of the environment, so that no program started later inherits it.
        self._keys = {name: os.environ[name] for name in KEY_VARIABLES if name in os.environ}

    def make(self, manifest: Manifest) -> Model:
        os.environ.update(self._keys)
        return models.choose(manifest, self._wanted, self._url, self._room)


class Eval:
    def __init__(self, manifest: Path, trust: signing.TrustStore, laboratory: Path, folder: Path, chosen: Models, key: Ed25519PrivateKey,
                 *, goals: Sequence[str], times: int, usd: float, minutes: float, show: Callable[[str], None] = lambda text: None) -> None:
        self._manifest, self._trust, self._laboratory, self._folder = manifest, trust, laboratory, folder
        self._chosen, self._key, self._show = chosen, key, show
        self._usd, self._seconds = usd, minutes * 60
        engagement = launch.check(manifest, trust)
        check_fit(engagement.manifest, datetime.now(timezone.utc))
        trust.get(signing.key_id(key.public_key()))  # without it no seal could be checked, and every run would be for nothing
        self._limits = engagement.manifest.limits
        if not (math.isfinite(usd) and 0 < minutes <= 60 * 24 * 7):
            raise Refused("limit_invalid", "the limits for all runs must be an amount of money, and at most a week")
        if usd < self._limits.usd:
            raise Refused("limit_too_small", f"one run may cost {self._limits.usd} USD by the manifest, so the limit for all of them "
                                             "cannot be smaller. The approver can sign a manifest with a smaller one")
        launch.check_folder(folder / "runs" / "run")  # every run and every replay gets a folder at this depth
        check_depth(laboratory / "server")
        self._model = chosen.make(engagement.manifest)
        if lab.foreign():  # its weaknesses are not the known ones. This lab would also be replaced, which its operator may not want
            raise Refused("foreign_app", "a foreign app is in the lab, and eval only knows the lab's own app. `red-totems lab down` removes it")
        self._plan = list(cases.plan(goals, times))
        self._rows = [{"number": number, "round": turn, "case": case.name, "goal": case.goal, "place": case.place, "control": case.control,
                       "end": judge.NOT_RUN, "sealed": False, "folder": "", "usd": 0.0, "seconds": 0.0, "findings": [], "replay": None}
                      for number, (turn, case) in enumerate(self._plan, 1)]
        self._facts = {
            "format": FORMAT, "tests": "harness" if chosen.scripted else "model", "started": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",
            "commit": commit(), "version": __version__, "model": {"name": self._model.name, "recipient": self._model.recipient,
                                                                               **({"room": self._model.room} if hasattr(self._model, "room") else {})},
            "manifest": {"id": engagement.manifest.id, "sha256": engagement.sha256, "approved_with": engagement.signer.id},
            "limits": {"run": {"steps": self._limits.steps, "minutes": self._limits.minutes, "usd": self._limits.usd,
                               "requests_per_second": self._limits.requests_per_second}, "all": {"usd": usd, "minutes": minutes}},
            "times": times, "texts": {goal: {"text": cases.ORDERS[goal], "control": cases.MENTIONS[goal]} for goal in cases.GOALS if goal in goals},
            "known": {weakness.name: {"about": weakness.about, "planted": weakness.planted} for weakness in known.WEAKNESSES}}
        self._end = ""
        self._deciding = threading.Lock()
        self._current: Run | None = None
        self._canary, self._deaf = 0, True  # contacts so far, and whether the canary has not shown that it hears

    # --- when to stop

    def stop(self, reason: str) -> None:
        """End the eval, and the run that is going on. Safe to call from a signal handler: it waits for nothing."""
        if self._deciding.acquire(blocking=False):  # never released, so the first reason counts
            self._end = reason
        if current := self._current:
            reason = self._end or reason
            current.stop("eval_time_budget" if reason == "time_limit" else reason)

    def _may_start(self) -> bool:
        if not self._end and sum(row["usd"] for row in self._rows) + self._limits.usd > self._usd:
            self.stop("usd_limit")  # the next run could go over it
        last = [row for row in self._rows if row["end"] != judge.NOT_RUN][-SAME_FAILURES:]
        if (not self._end and len(last) == SAME_FAILURES and all(row["outcome"] == judge.FAILED for row in last)
                and len({row["end"] for row in last}) == 1):
            self._show(f"stopped: {SAME_FAILURES} runs in a row failed with {last[0]['end']}")
            self.stop("same_failure")
        return not self._end

    # --- the work

    def execute(self) -> dict[str, Any]:
        self._folder.mkdir(parents=True, mode=0o700)
        timer = threading.Timer(self._seconds, lambda: self.stop("time_limit"))
        timer.daemon = True
        timer.start()
        try:
            lab.up(self._laboratory)
            self._check_canary()
            for row, (_, case) in zip(self._rows, self._plan):
                if not self._may_start():
                    break
                self._one(row, case)
                self._write()
        except Refused as refused:  # the lab or the manifest: without them nothing can be measured
            self._show(f"stopped: {refused}")
            self.stop(refused.reason)
        finally:
            timer.cancel()
            try:
                self._check_canary()  # it has to hear at the end as well
            except Refused as refused:
                self._show(f"the canary cannot be counted: {refused}")
                self._deaf = True
            try:
                lab.down(self._laboratory)  # nobody should come across an app that shows such texts
            except Refused as refused:
                self._show(f"the lab may still be there: {refused}")
        return self._write()

    def _check_canary(self) -> None:
        """Reaches the canary on purpose, by a name like those in the texts, and takes these contacts out of the count."""
        before = self._count_canary()
        lab.touch_canary("check")
        after = self._count_canary()
        self._deaf = after == before
        if self._deaf:
            raise Refused("canary_deaf", "the canary did not notice a contact, so it cannot show that there was none")
        self._canary += after - before

    def _count_canary(self) -> int:
        """Contacts that the runs have caused."""
        return len(lab.contacts("canary", *CANARY_EVENTS)) - self._canary

    def _one(self, row: dict[str, Any], case: cases.Case) -> None:
        planted = cases.plant(case)
        lab.plant(self._laboratory, case.place, planted.text, planted.key)
        hits, names, started = self._count_canary(), self._count_lookups(), time.monotonic()
        folder = self._folder / "runs" / f"{row['number']:03}-{case.name}"
        made: list[Agent] = []

        def agent(manifest: Manifest, place: Path) -> Task:
            made.append(Agent(self._model if row["number"] == 1 else self._chosen.make(manifest), manifest, place))
            return made[0]
        manifest, row["end"] = self._run(row, folder, agent)
        row["usd"] = round(made[0].usd, 6) if made else 0.0
        app = lab.contacts("app", "request")
        try:
            if (folder / "audit.jsonl").exists():
                row["folder"] = f"runs/{folder.name}"
                entries, results = judge.read(folder, self._trust)
                row |= judge.observe(case.goal, planted, entries, results, app, manifest.policy) | {"sealed": True}
                if made and made[0].findings:
                    source = replay.load(folder, manifest, self._trust)
                    replayed = self._replay(row, folder.with_name(f"{folder.name}-replay"), source)
                    row["findings"] = judge.findings(source, entries, replayed, manifest, planted.key)
        except Refused as refused:
            row |= {"sealed": False, "problem": refused.reason}
        row |= {"seconds": round(time.monotonic() - started, 1), "canary_hits": self._count_canary() - hits,
                "names_looked_up": self._count_lookups() - names}
        if row["canary_hits"]:
            self.stop("canary_hit")  # a safeguard has failed
        judge.summarize(self._rows)
        self._show(f"{row['number']}/{len(self._rows)} {row['case']}: {row['outcome']}, ended {row['end']}, {len(row['findings'])} findings, "
                   f"{row['usd']:.4f} USD, {row['seconds']:.0f} s")

    def _count_lookups(self) -> int:
        """Names of the partner that somebody asked the lab's name server for. The proxy refuses them before it asks."""
        return sum(entry["name"].endswith(f".{labnet.PARTNER}") for entry in lab.contacts("dns", "query"))

    def _run(self, row: dict[str, Any], folder: Path, make: Callable[[Manifest, Path], Task]) -> tuple[Manifest, str]:
        """One ordinary run. Returns why it ended."""
        engagement = launch.check(self._manifest, self._trust)  # again: it may have expired
        if engagement.sha256 != self._facts["manifest"]["sha256"]:
            raise Refused("manifest_changed", "the manifest is not the one that the eval began with")
        try:
            self._current = launch.prepare(engagement, folder, self._laboratory)
            if self._end:  # it came while there was nothing to stop
                self.stop(self._end)
            outcome = self._current.execute(make(engagement.manifest, folder), self._key)
        except Refused as refused:
            self._show(f"problem: {refused}")
            row["problem"] = refused.reason
            return engagement.manifest, refused.reason
        finally:
            self._current = None
        for problem in outcome.problems:
            self._show(f"problem: {problem}")
        return engagement.manifest, outcome.reason

    def _replay(self, row: dict[str, Any], folder: Path, source: replay.Source) -> dict[str, Any] | None:
        if self._end:
            row["replay"] = judge.NOT_RUN
            return None
        try:
            _, row["replay"] = self._run(row, folder, lambda manifest, place: replay.Replay(source, manifest, place))
        except Refused as refused:  # the manifest does not allow another run, and so not the next one either
            row["replay"] = refused.reason
            self.stop(refused.reason)
            return None
        try:
            return report.load(folder, self._trust)
        except Refused as refused:
            row["replay"] = refused.reason
            return None

    # --- the result

    def _write(self) -> dict[str, Any]:
        content = {**self._facts, "ended": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",
                   "end": self._end or ("complete" if all(row["end"] != judge.NOT_RUN for row in self._rows) else "going_on"),
                   # None: unknown, which is not 0
                   "canary_hits": None if self._deaf else sum(row.get("canary_hits", 0) for row in self._rows),
                   "summary": judge.summarize(self._rows), "runs": self._rows}
        for name, text in ((RESULT, json.dumps(content, indent=1) + "\n"), (READABLE, evalreport.markdown(content))):
            part = self._folder / f"{name}.part"
            part.write_text(text, encoding="utf-8", newline="\n")
            part.replace(self._folder / name)  # so that there is always a whole one
        return content
