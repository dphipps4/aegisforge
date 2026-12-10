"""The cleanliness check refuses what it should and passes what it should."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import scrub_check  # noqa: E402


def repo(tmp_path: Path, files: dict[str, str], message: str = "first") -> Path:
    for name, body in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)  # noqa: E731
    run("init", "-q")
    run("add", "-A")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", message)
    return tmp_path


def test_a_clean_tree_passes(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_SCRUB_TERMS", "secret-host-9\n")
    assert scrub_check.check(repo(tmp_path, {"a.txt": "hello\n"})) == []


def test_a_planted_private_term_is_refused_by_position_not_value(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_SCRUB_TERMS", "# comment\nother\nSecret-Host-9\n")
    problems = scrub_check.check(repo(tmp_path, {"docs/x.md": "ok\nssh root@SECRET-host-9 now\n"}))
    assert problems == ["docs/x.md:2: private term #2"]
    assert "secret-host-9" not in " ".join(problems).lower()


def test_a_term_in_a_commit_message_or_file_name_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_SCRUB_TERMS", "secret-host-9\n")
    problems = scrub_check.check(repo(tmp_path, {"secret-host-9.txt": "x\n"}, message="deploy to secret-host-9"))
    assert any("file name" in p for p in problems)
    assert any(p.startswith("commit ") for p in problems)


def test_secret_shapes_are_refused_without_any_private_list(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SCRUB_TERMS", raising=False)
    monkeypatch.setenv("AEGIS_SCRUB_TERMS_FILE", str(tmp_path / "absent"))
    key = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
    token = "ghp_" + "a" * 36
    problems = scrub_check.check(repo(tmp_path, {"k": key + "\n", "t": f"token={token}\n"}))
    assert sorted(p.split(": ", 1)[1] for p in problems) == ["GitHub token", "private key"]
