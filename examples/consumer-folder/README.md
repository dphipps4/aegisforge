# A consumer's folder

This is what a product that uses AegisForge keeps in its own repository and mounts read-only at
`/config`. Copy it, replace its contents with your own, and prove it in your pipeline:

    docker run --rm -v "$PWD/aegisforge:/config:ro" ghcr.io/dphipps4/aegisforge/tune prove /config

| Path | What it is |
|---|---|
| `lessons/*.yaml` | Your lessons. Each has a reason and, when it quiets or trusts, a line of yours that must stay quiet and a look-alike that must still alarm. |
| `samples/*.json` | More samples, for a lesson by its slug or for one of your Wazuh rule files. |
| `rules/falco/`, `rules/wazuh/`, `rules/crowdsec/` (`scenarios/`, `whitelists/`, `acquis/`, `profiles.yaml`) | Detector rules that are yours, including the ones you ran before AegisForge: any Wazuh id from 100000 to 120000, and changes to stock Falco rules. A rule file may not switch a rule off or touch a floor, and the proof names every stock rule it changes. See `docs/configuration.md`. |
| `hooks.yaml` | What the response ladder calls when it trips and when it releases. The signing secret is a file elsewhere, never in this folder. |

Nothing in this folder is a secret.
