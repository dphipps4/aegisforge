# Releasing (for the maintainer)

A release is a version tag. The release workflow builds every image, signs each one with its own
identity, publishes the compose application with every image resolved to its digest, and creates
the GitHub release. Nothing is signed with a key anyone holds, and nothing is deployed: each
consumer chooses a version, and each server's puller checks the signatures before it starts anything.

## Where the workflow is

`.github/workflows/release.yml`. Its path is its identity: the pullers trust only a signature whose
certificate names that file of this repository, on the default branch or a `v` tag, so the file
keeps that name.

In the repository's settings, under Actions, the workflow's token needs to be allowed to write
packages; the file asks for exactly three permissions and holds no secret.

## Each release

    just release

That is the whole of it. With no version it makes the release candidate after the newest tag;
`just release 1.0.0` names one. The script behind it, `tools/release.sh`, tags the commit GitHub
has on the default branch, and only when that commit's checks are green; waits for the workflow;
and then checks that every package can be pulled without signing in. It refuses a version that
exists: a version means exact bytes and is never moved.

By hand, the same thing is:

    git tag v1.0.0-rc.1
    git push origin v1.0.0-rc.1

A version with a hyphen is a release candidate and is marked as a pre-release.

## What to check afterwards

1. The run is green. Its last step but one verifies one image and the compose application against
   the identity the pullers use; a release they would refuse stops there.
2. The packages are public (`just release` checks this, and `just release-check 1.0.0-rc.1` checks
   it again): `falco`, `crowdsec`, `bouncer`, `wazuh-manager`, `wazuh-agent`, `intake`, `tune`,
   `scan`, `console`, `postgres`, `demo` and `compose`. GitHub makes a new package private; set each
   to public once.
3. On a clean machine, a compose file that holds only this starts the laptop profiles:

       include:
         - path: oci://ghcr.io/dphipps4/aegisforge/compose:1.0.0-rc.1

4. Change `examples/quick-start/compose.yaml` and the two pages that name a version to the new one.

## What has not been proved

The workflow has run for release candidates only: `v1.0.0-rc.2` to `v1.0.0-rc.4` each built,
signed and published every image and the compose application, and the packages can be pulled
without signing in. No final version has been tagged. Everything in the workflow that can be
checked without a registry is also checked by `tests/test_release_workflow.py`: every image the
compose files name is built, every Dockerfile it names exists, every action is pinned to a commit,
the compose application publishes in a dry run.

The tag `edge` is what the compose files fall back to when `AEGIS_VERSION` is not set, and what
the one-line `docker run` commands on the pages name. Every release moves it to the images it has
just built, so `edge` is always the newest release, candidate or final. The first release to do
so is the one after `v1.0.0-rc.4`: until that run is green, `edge` exists only where a checkout
has built it. Check it afterwards without signing in:

    docker pull ghcr.io/dphipps4/aegisforge/tune:edge
