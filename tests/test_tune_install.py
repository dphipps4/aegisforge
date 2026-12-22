"""The installer: copy by checksum, write only what changed, remove what is no longer rendered."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import seed_lessons  # noqa: E402

from tune import install, render  # noqa: E402

FILES = render.render_all(seed_lessons())


def test_local_directory_writes_every_file_the_first_time_and_nothing_the_second(tmp_path):
    installer = install.LocalDirectory(tmp_path)
    first = installer.install(FILES)
    assert sorted(first["changed"]) == sorted(FILES) and first["unchanged"] == []
    assert (tmp_path / "wazuh/local_rules.xml").read_text() == FILES["wazuh/local_rules.xml"]
    stamps = {p: (tmp_path / p).stat().st_mtime_ns for p in FILES}
    time.sleep(0.02)
    second = installer.install(FILES)
    assert second["changed"] == [] and sorted(second["unchanged"]) == sorted(FILES)
    assert {p: (tmp_path / p).stat().st_mtime_ns for p in FILES} == stamps, "an identical file is never rewritten"


def test_local_directory_rewrites_only_the_file_whose_content_changed(tmp_path):
    installer = install.LocalDirectory(tmp_path)
    installer.install(FILES)
    changed = dict(FILES, **{"falco/aegis_overrides.yaml": FILES["falco/aegis_overrides.yaml"] + "# more\n"})
    assert installer.install(changed)["changed"] == ["falco/aegis_overrides.yaml"]
    assert not list(tmp_path.rglob("*.part"))


def test_local_directory_removes_a_file_no_longer_rendered_and_nothing_that_is_not_ours(tmp_path):
    # Measured 2026-12-19: a CrowdSec lesson switched off stayed in force, because its parser file stayed.
    installer = install.LocalDirectory(tmp_path)
    retired = "crowdsec/parsers/s02-enrich/aegis-a-lesson-since-switched-off.yaml"
    installer.install({**FILES, retired: "name: retired\n"})
    (tmp_path / "candidate/abc").mkdir(parents=True)
    (tmp_path / "candidate/abc/READY").write_text("")
    (tmp_path / "falco/aegis_overrides.yaml.part").write_text("half written")
    again = installer.install(FILES)
    assert again["removed"] == [retired] and not (tmp_path / retired).exists()
    assert (tmp_path / "candidate/abc/READY").is_file(), "the candidate folder is not the installer's to clean"
    assert (tmp_path / "falco/aegis_overrides.yaml.part").is_file()
    assert again["changed"] == [] and sorted(again["unchanged"]) == sorted(FILES)
    assert installer.install(FILES)["removed"] == []
