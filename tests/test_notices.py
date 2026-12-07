import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gen_notices", ROOT / "tools/gen-notices.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


def test_license_copies_are_current():
    want = gen.build()
    for out in gen.OUTPUTS:
        assert out.read_text() == want, f"{out} is stale: run tools/gen-notices.py"


def test_every_license_file_is_referenced():
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text()
    for f in (ROOT / "licenses").glob("*.txt"):
        assert f.name in notices, f"{f.name} not mentioned in THIRD_PARTY_NOTICES.md"


def test_licenses_served_as_text():
    from bulwark import webui
    assert webui.TYPES[".txt"].startswith("text/plain")
