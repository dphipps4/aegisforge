# Contributing

Thank you for helping. A few rules keep the project safe to run on real servers.

## How changes get in

1. **Open an issue first** for anything larger than a small fix, so the approach is agreed before you build.
2. **Fork** the repository and work on a branch in your fork. Nobody but the maintainer can push here.
3. **Open a pull request** against `main`. Every pull request needs:
   - unit tests that exercise the change and fail without it;
   - passing checks (tests, the cleanliness check, the rule replays);
   - for a tuning lesson: the reason, a real example line that must stay quiet, and a neighboring
     line that must still raise an alarm.
4. The maintainer reviews and merges. Pull requests are squashed to one commit.

## What will not be merged

- A rule that quiets an alarm by network address or address range. Exceptions name a program, a
  file or a command line.
- Anything that weakens a floor: the rules that trigger the response ladder, the two-example
  requirement, the limit on how long a response may hold by itself.
- Secrets, host names or addresses of real systems, in files or in commit messages.

## Contributor agreement

AegisForge is offered under the AGPL and under a commercial license. That is possible only if
the project may license every line, so a first contribution needs your agreement to [CLA.md](CLA.md).
You keep your copyright. To agree, put the sentence at the bottom of that page in your pull request.

## Running the tests

The Python tests need Python 3.12, `pytest`, and the packages each part lists beside its code.
With [uv](https://docs.astral.sh/uv/):

    uv run --no-project --with pytest \
        --with-requirements intake/requirements.txt \
        --with-requirements tune/requirements.txt \
        python -m pytest -q

Or with pip, in a virtual environment:

    pip install pytest -r intake/requirements.txt -r tune/requirements.txt
    python -m pytest -q

The tests that need Docker or `jq` are skipped when it is not installed. The whole run takes about
three minutes.

The cleanliness check looks for secrets and for the names and addresses of real systems:

    python3 tools/scrub_check.py

The console has its own tests and needs Node 22 or newer:

    cd console
    npm ci
    npm test

All three run on every pull request (`.github/workflows/checks.yml`).
