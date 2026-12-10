"""Shared helpers for the tuning tests. Holds no tests."""
from __future__ import annotations

import copy
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tune import seed_data  # noqa: E402


def seed_lessons() -> list[dict]:
    """The starter set in the shape the script reads from the database."""
    lessons = []
    for detector, rows in seed_data.LESSONS.items():
        for row in rows:
            lesson = copy.deepcopy(row)
            lesson.update({"detector": detector, "enabled": True, "floor": row.get("floor", False),
                           "id": f"{detector}:{row['slug']}"})
            lessons.append(lesson)
    return lessons


def lesson(detector: str, slug: str, kind: str, match: dict, action: dict, samples=None, **more) -> dict:
    base = {"detector": detector, "slug": slug, "title": f"Lesson {slug}", "kind": kind, "match": match,
            "action": action, "reason": "because", "enabled": True, "floor": False, "samples": samples or [],
            "id": f"{detector}:{slug}"}
    base.update(more)
    return base


def by_slug(lessons: list[dict], slug: str) -> dict:
    return next(l for l in lessons if l["slug"] == slug)


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0
