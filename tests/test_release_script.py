"""tools/release.sh, the script behind `just release`: what it guesses, and what it refuses before it touches anything."""
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "release.sh"
TEXT = SCRIPT.read_text()


def run(*args, stdin=""):
    return subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, input=stdin)


@pytest.mark.parametrize("newest, wanted", [("v1.0.0-rc.4", "v1.0.0-rc.5"), ("v1.0.0-rc.9", "v1.0.0-rc.10"), ("v2.3.1-rc.1", "v2.3.1-rc.2")])
def test_with_no_version_it_is_the_release_candidate_after_the_newest_tag(newest, wanted):
    done = run("next", stdin=newest + "\nv0.0.1\n")
    assert done.returncode == 0 and done.stdout.strip() == wanted


@pytest.mark.parametrize("newest", ["v1.0.0", "", "edge", "v1.0.0-rc.4; echo x"])
def test_a_final_version_is_never_guessed(newest):
    done = run("next", stdin=newest + "\n")
    assert done.returncode == 1 and done.stdout == "" and "cannot be guessed" in done.stderr


def test_it_tags_only_the_default_branch_as_github_has_it_and_only_when_its_checks_are_green():
    assert 'commit=$(git rev-parse "origin/$branch")' in TEXT and 'git tag "$tag" "$commit"' in TEXT
    tagging = TEXT.index('git tag "$tag" "$commit"')
    assert TEXT.index('[ "$checks" = success ] || fail') < tagging, "the checks are read before anything is tagged"
    assert TEXT.index("exists. A version means exact bytes") < tagging, "a version that exists is refused first"
    assert "--force" not in TEXT and "tag -d" not in TEXT and "push --delete" not in TEXT, "a tag is never moved or removed"


def test_it_asks_before_it_tags_and_the_question_can_be_answered_ahead():
    assert TEXT.index("read -r -p") < TEXT.index('git tag "$tag" "$commit"')
    assert '"${AEGIS_RELEASE_YES:-}" != 1' in TEXT


def test_what_it_checks_comes_from_the_releases_own_file_and_includes_edge():
    assert "aegisforge-release.json" in TEXT and "jq -r '.images | keys[]'" in TEXT
    assert 'pullable "$repo/$name" edge' in TEXT
    assert "/settings" in TEXT, "it names the page where a private package is made public"


def test_the_just_recipes_only_call_the_script():
    justfile = (REPO / "justfile").read_text()
    assert "@tools/release.sh {{ version }}" in justfile and "@tools/release.sh check {{ version }}" in justfile
    assert "git tag" not in justfile and "git push" not in justfile


def test_bad_usage_changes_nothing():
    assert run("check").returncode == 1
    assert run("1.0.0", "extra").returncode == 1
