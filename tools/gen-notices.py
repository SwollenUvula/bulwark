#!/usr/bin/env python3
"""Build licenses.txt (Bulwark's licence, THIRD_PARTY_NOTICES.md and every text in
licenses/) for the web dashboard and the Android app. Run after changing any of them;
tests/test_notices.py fails if the copies are out of date."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUTS = [ROOT / "bulwark/static/licenses.txt", ROOT / "android/app/src/main/assets/licenses.txt"]
RULE = "=" * 72


def build() -> str:
    parts = ["Bulwark: open-source licenses\n", RULE, "Bulwark itself (LICENSE)", RULE,
             (ROOT / "LICENSE").read_text().strip() + "\n", RULE, "THIRD_PARTY_NOTICES.md", RULE,
             (ROOT / "THIRD_PARTY_NOTICES.md").read_text().strip() + "\n"]
    for f in sorted((ROOT / "licenses").glob("*.txt")):
        parts += [RULE, f"licenses/{f.name}", RULE, f.read_text().strip() + "\n"]
    return "\n".join(parts)


if __name__ == "__main__":
    text = build()
    for out in OUTPUTS:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        print(f"wrote {out.relative_to(ROOT)} ({len(text):,} bytes)", file=sys.stderr)
