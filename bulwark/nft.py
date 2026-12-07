"""nftables driver with commit-confirm (auto-rollback) semantics."""
from __future__ import annotations

import logging
import subprocess
import time
from pathlib import Path

from .ruleset import TABLE

log = logging.getLogger("bulwark.nft")


class NftError(RuntimeError):
    pass


class Nft:
    def __init__(self, dry_run: bool = False, binary: str = "nft"):
        self.dry_run = dry_run
        self.binary = binary
        self.applied: list[str] = []      # dry-run record (also handy in tests)

    def _run(self, args: list[str], stdin: str | None = None) -> str:
        if self.dry_run:
            self.applied.append(" ".join(args) + ("\n" + stdin if stdin else ""))
            return ""
        p = subprocess.run([self.binary, *args], input=stdin, capture_output=True, text=True)
        if p.returncode != 0:
            raise NftError(p.stderr.strip() or f"nft exited {p.returncode}")
        return p.stdout

    def check(self, text: str) -> None:
        if not self.dry_run:
            self._run(["-c", "-f", "-"], text)

    def load(self, text: str) -> None:
        self.check(text)
        self._run(["-f", "-"], text)

    def add_element(self, set_name: str, ip: str, timeout: int) -> None:
        self._run(["add", "element", "inet", TABLE, set_name, f"{{ {ip} timeout {int(timeout)}s }}"])

    def delete_element(self, set_name: str, ip: str) -> None:
        try:
            self._run(["delete", "element", "inet", TABLE, set_name, f"{{ {ip} }}"])
        except NftError as e:
            log.debug("delete element %s from %s: %s", ip, set_name, e)

    def counters(self) -> dict[str, tuple[int, int]]:
        """Named counters in Bulwark's table: name -> (packets, bytes)."""
        import json
        out = self._run(["-j", "list", "counters", "table", "inet", TABLE])
        res = {}
        for item in json.loads(out or "{}").get("nftables", []):
            c = item.get("counter")
            if c and "name" in c:
                res[c["name"]] = (int(c.get("packets", 0)), int(c.get("bytes", 0)))
        return res

    def replace_set(self, set_name: str, elems: list[str], chunk: int = 5000) -> None:
        """Atomically replace the contents of an interval set."""
        lines = [f"flush set inet {TABLE} {set_name}"]
        for n in range(0, len(elems), chunk):
            lines.append(f"add element inet {TABLE} {set_name} {{ " + ", ".join(elems[n:n + chunk]) + " }")
        self._run(["-f", "-"], "\n".join(lines) + "\n")


class CommitConfirm:
    """Apply a ruleset; roll back unless confirmed within `timeout` seconds.

    This is what stops a bad change (from a human in the GUI, or from the AI
    engine) from cutting off remote access permanently.
    """

    def __init__(self, nft: Nft, state_dir: Path):
        self.nft = nft
        self.good_path = Path(state_dir) / "ruleset.good.nft"
        self.pending: str | None = None
        self.deadline: float | None = None

    @property
    def last_good(self) -> str | None:
        return self.good_path.read_text() if self.good_path.exists() else None

    def apply_now(self, text: str) -> None:
        """Apply and mark good immediately (boot, or changes that need no confirmation)."""
        self.nft.load(text)
        self._save_good(text)

    def apply(self, text: str, timeout: int = 60) -> None:
        self.nft.load(text)
        self.pending, self.deadline = text, time.time() + timeout
        log.warning("ruleset applied; will roll back in %ss unless confirmed", timeout)

    def confirm(self) -> bool:
        if self.pending is None:
            return False
        self._save_good(self.pending)
        self.pending = self.deadline = None
        log.info("ruleset confirmed")
        return True

    def tick(self, now: float | None = None) -> bool:
        """Call periodically. Returns True if a rollback happened."""
        if self.deadline is None or (now or time.time()) < self.deadline:
            return False
        good = self.last_good
        self.pending = self.deadline = None
        if good:
            self.nft.load(good)
            log.error("ruleset not confirmed in time: rolled back to last good ruleset")
            return True
        return False

    def _save_good(self, text: str) -> None:
        self.good_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.good_path.with_suffix(".tmp")
        tmp.write_text(text)
        tmp.replace(self.good_path)
