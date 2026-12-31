"""CI must use exactly the pinned tool versions and commit-pinned actions."""
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def pins() -> dict[str, str]:
    lines = (ROOT / "toolchain.versions").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_workflow_env_matches_toolchain():
    workflow = (ROOT / ".github/workflows/guardrails.yml").read_text()
    for key, value in pins().items():
        assert re.search(rf'^\s+{key}: "{re.escape(value)}"$', workflow, re.M), f"{key} differs from toolchain.versions"


def test_third_party_actions_are_pinned_to_commits():
    for path in (ROOT / ".github").rglob("*.yml"):
        for ref in re.findall(r"uses:\s*([^\s#]+)", path.read_text()):
            if ref.startswith("./"):
                continue
            pinned = re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref)
            assert pinned, f"{path.name}: {ref} is not pinned to a commit SHA"


def test_policy_engine_is_pinned_to_a_commit():
    lock = (ROOT / "policy-gate/policy.lock").read_text()
    assert re.search(r"^ENGINE_COMMIT=[0-9a-f]{40}$", lock, re.M)


def test_every_checkov_skip_has_a_reason():
    for path in (ROOT / "terraform").rglob("*.tf"):
        for line in path.read_text().splitlines():
            if "checkov:skip=" in line:
                assert re.search(r"checkov:skip=CKV2?_AWS_\d+:\S.{10,}", line), f"{path}: skip without a reason: {line}"


def test_remediation_functions_have_a_handler_and_tests():
    for fn in ("s3_public_access", "sg_open_ssh", "root_access_key"):
        assert "def lambda_handler" in (ROOT / "lambdas" / fn / "handler.py").read_text()
        assert (ROOT / "tests" / f"test_{fn}.py").exists()


def test_gate_preserves_existing_mismatched_checkout(tmp_path):
    engine = tmp_path / "developer-checkout"
    subprocess.run(["git", "init", "-q", str(engine)], check=True)
    sentinel = engine / "local-work.txt"
    sentinel.write_text("unfinished work")
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/gate.sh"), str(ROOT / "terraform"), str(tmp_path / "output")],
        env={**os.environ, "ENGINE_DIR": str(engine), "TERRAFORM": "false", "GIT_ALLOW_PROTOCOL": "file"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 3
    assert "Refusing to replace" in result.stderr
    assert sentinel.read_text() == "unfinished work"
