# Releasing (for the maintainer)

A release is a version tag. The release workflow builds every image, signs each one with its own
identity, publishes the compose application with every image resolved to its digest, and creates
the GitHub release. Nothing is signed with a key anyone holds, and nothing is deployed: each
consumer chooses a version, and each server's puller checks the signatures before it starts anything.

## Once: put the workflow in place

The workflow is kept at `deploy/release.workflow.example.yml` until the maintainer moves it, because
it is his repository's workflow folder and his signature:

    git mv deploy/release.workflow.example.yml .github/workflows/release.yml

Its path is its identity. The pullers trust only a signature whose certificate names
`.github/workflows/release.yml` of this repository, on the default branch or a `v` tag, so the file
keeps that name.

In the repository's settings, under Actions, the workflow's token needs to be allowed to write
packages; the file asks for exactly three permissions and holds no secret.

## Each release

    git tag v1.0.0-rc.1
    git push origin v1.0.0-rc.1

A version with a hyphen is a release candidate and is marked as a pre-release.

## What to check afterwards

1. The run is green. Its last step but one verifies one image and the compose application against
   the identity the pullers use; a release they would refuse stops there.
2. The packages are public: `falco`, `crowdsec`, `wazuh-manager`, `wazuh-agent`, `intake`, `tune`,
   `scan`, `console`, `postgres`, `demo` and `compose`. GitHub makes a new package private; set each
   to public once.
3. On a clean machine, a compose file that holds only this starts the laptop profiles:

       include:
         - path: oci://ghcr.io/dphipps4/aegisforge/compose:1.0.0-rc.1

4. Change `examples/quick-start/compose.yaml` and the two pages that name a version to the new one.

## What has not been proved

This workflow has never run. Everything in it that can be checked without a registry is checked by
`tests/test_release_workflow.py`: every image the compose files name is built, every Dockerfile it
names exists, every action is pinned to a commit, the compose application publishes in a dry run.
The first tag is its first real run, and a release candidate is the right first tag for that reason.
