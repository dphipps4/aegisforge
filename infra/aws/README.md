# Amazon Web Services

This folder arrives in version 2. It is empty on purpose: version 1 runs on Hetzner Cloud
(see `../hetzner/`), and a half-built second cloud would be a promise the drills have not kept.

When it lands, this folder will hold the same product on EC2, and only this changes:

- A VPC, three subnets, security groups and three instances, one per role (`web`, `data`,
  `security`), with the same four values flowing upward: the three private addresses and the
  network range.
- Vault unsealing itself through AWS KMS. This removes version 1's known limit, that a restart of
  the security server needs the operator once.
- Evidence and backups going to S3 with object lock, in place of the offsite Storage Box.
- Fail over rebuilding in a second region from an image and the S3 copy.
- Optionally, the Postgres parts pointed at Amazon RDS. The Read-only rung moves group
  memberships and needs no superuser, so it works the same way.

The detectors, the tuning tables, the console, the channels and the ladder do not change. The
plan and the order of versions are in `docs/roadmap.md`.
