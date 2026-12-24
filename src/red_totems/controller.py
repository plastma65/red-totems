# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""One run, from the first entry in the audit log to its seal.

The thread that called `execute` does nothing but check whether the run may go on, and renews the lease if so. The
work, one command or an agent, happens in another thread. If the checks fail, or hang, the lease is not renewed and
the proxy stops.
"""

from __future__ import annotations

import hashlib
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from red_totems import __version__, signing
from red_totems.audit import AuditError, AuditLog, Chain
from red_totems.errors import Refused
from red_totems.lease import RENEW_SECONDS, Lease
from red_totems.policy import check_time
from red_totems.sandbox import OnEvent, Result

SHARED = "shared"  # the part of the run's folder that the proxy can read; removed at the end


class Containers(Protocol):
    def start(self, on_event: OnEvent, on_end: Callable[[str], None]) -> None: ...
    def run(self, command: str, seconds: int | None = None) -> Result: ...
    def gone(self) -> str: ...
    def cut(self) -> None: ...
    def close(self) -> None: ...


class Task(Protocol):
    def work(self, box: Containers, log: AuditLog) -> str:
        """Returns why it ended. Runs in a thread of its own."""

    def cancel(self) -> None:
        """Make `work` return soon. May be called more than once, and after `work` has returned."""


class Command:
    """One shell command in the sandbox."""

    def __init__(self, command: str) -> None:
        self._command = command
        self.result: Result | None = None

    def work(self, box: Containers, log: AuditLog) -> str:
        self.result = logged_run(box, log, self._command)
        return "finished"

    def cancel(self) -> None:
        pass  # it ends with the sandbox


def logged_run(box: Containers, log: AuditLog, command: str, seconds: int | None = None) -> Result:
    # Only a hash: a command may hold a password.
    log.append("controller", "command_started", sha256=hashlib.sha256(command.encode()).hexdigest())
    result = box.run(command, seconds)
    log.append("controller", "command_ended", exit_code=result.exit_code, bytes=len(result.output))
    return result


@dataclass(frozen=True)
class Outcome:
    reason: str
    chain: Chain
    problems: tuple[str, ...]


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Run:
    def __init__(self, engagement: signing.Engagement, folder: Path, box: Containers,
                 now: Callable[[], datetime] = _now, clock: Callable[[], float] = time.monotonic) -> None:
        self._engagement, self._folder, self._box, self._now, self._clock = engagement, folder, box, now, clock
        self._wake, self._deciding = threading.Event(), threading.Lock()
        self._reason = ""
        self._problems: list[str] = []

    def stop(self, reason: str) -> None:
        """End the run. The first reason counts. Safe to call from any thread and from a signal handler."""
        if self._deciding.acquire(blocking=False):  # never released
            self._reason = reason
            self._wake.set()

    def execute(self, task: Task, key: Ed25519PrivateKey) -> Outcome:
        """Do the task, then seal the log with the operator's key."""
        try:
            log = AuditLog(self._folder)
            manifest = self._engagement.manifest
            log.append("controller", "run_started", engagement=manifest.id, manifest_sha256=self._engagement.sha256,
                       approved_with=self._engagement.signer.id, operator=manifest.operator, version=__version__)
        except AuditError as error:
            raise Refused("audit_failed", str(error)) from error
        lease_folder = self._folder / SHARED / "lease"
        lease_folder.mkdir(parents=True)
        lease = Lease(lease_folder / "lease")
        for path, mode in ((lease_folder, 0o755), (lease_folder / "lease", 0o644)):
            path.chmod(mode)
        worker = threading.Thread(target=self._work, args=(log, task), daemon=True)
        worker.start()
        try:
            self._supervise(lease)
        finally:
            lease.close()
            task.cancel()
            self._tidy(self._box.cut)
            self._tidy(self._box.close)  # ends a command that is still running, which the worker waits for
            worker.join(60)
            self._tidy(self._box.close)  # and whatever the worker was starting at that moment
            shutil.rmtree(self._folder / SHARED, ignore_errors=True)
        try:
            log.append("controller", "run_ended", reason=self._reason)
        except AuditError as error:
            raise Refused("audit_failed", f"the run was stopped and its log is not sealed: {error}") from error
        finally:
            chain = log.close()
        signing.seal_audit(self._folder, chain, key)
        return Outcome(self._reason, chain, tuple(self._problems))

    def _supervise(self, lease: Lease) -> None:
        manifest = self._engagement.manifest
        deadline = self._clock() + manifest.limits.minutes * 60
        while True:
            if refusal := check_time(manifest.policy, self._now()):
                self.stop(refusal.reason.value)
            elif self._clock() >= deadline:
                self.stop("time_budget")
            if self._wake.is_set():
                return
            try:
                lease.renew()
            except OSError as error:
                self._problems.append(f"the lease could not be renewed: {error}")
                self.stop("lease_failed")
            self._wake.wait(RENEW_SECONDS)

    def _work(self, log: AuditLog, task: Task) -> None:
        def store(event: str, data: dict[str, Any]) -> None:
            try:
                log.append("proxy", event, **data)
            except AuditError:
                self.stop("audit_failed")
                raise

        try:
            self._box.start(store, self.stop)
            reason = task.work(self._box, log)
            # Whatever the task makes of it: without both containers its work did not come to its end.
            self.stop(self._box.gone() or reason)
        except AuditError:
            self.stop("audit_failed")
        except Exception as error:
            self._problems.append(str(error))
            self.stop(error.reason if isinstance(error, Refused) else "controller_error")

    def _tidy(self, step: Callable[[], None]) -> None:
        try:
            step()
        except Refused as error:  # without a lease the proxy ends by itself
            self._problems.append(f"{error}; `red-totems lab down` removes what is left")
