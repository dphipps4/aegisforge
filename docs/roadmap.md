# Roadmap

AegisForge grows one destination at a time. Each version is the whole product on that destination:
the three detectors, the tuning tables, the console, the alert channels, the response ladder and the
timed recovery drill. A version is finished when its drills pass there, not when the code compiles.

| Version | Where it runs | State |
|---|---|---|
| 1 | Hetzner Cloud, three servers | Building now |
| 2 | Amazon Web Services, virtual servers | Next |
| 3 | Amazon Elastic Kubernetes Service | After version 2 |
| 4 | A second Kubernetes home | Proposed below, not decided |

## Version 1: Hetzner

Three servers on a private network: `web`, `data` and `security`.

- CrowdSec, Falco and Wazuh, tuned from tables in your own Postgres.
- The console, with Google sign-in.
- ntfy, Slack and Better Stack channels, each independent.
- The ladder: Block and Read-only by themselves, Rotate and Fail over on your word.
- Vault for every credential. No password is typed or stored on a disk.
- A monthly recovery drill that rebuilds the data server in a second location, timed by stage.

Known limit: Hetzner has no key service, so Vault's unseal key is delivered into memory by the
operator at start. A restart of the security server needs the operator once.

## Version 2: Amazon Web Services

The same product on EC2. What changes, and only this:

- `infra/aws/` beside `infra/hetzner/`: a VPC, three subnets, security groups, three instances.
- Vault unseals itself through AWS KMS, which removes version 1's known limit.
- Evidence and backups go to S3 with object lock, in place of the Storage Box.
- Fail over rebuilds in a second region from an image and the S3 copy.
- Optional: point the Postgres parts at Amazon RDS. The Read-only rung works the same way, since
  it moves group memberships and needs no superuser.

Everything above the servers already reads only four values (three private addresses and the
network range), so the detectors, the tuning, the console and the channels do not change.

## Version 3: Amazon Elastic Kubernetes Service

The product for a cluster, where a "server" is a node and a "program" is a container in a pod.

- Falco as a DaemonSet on every node; the Wazuh agent the same way; CrowdSec at the ingress.
- One Helm chart for the security parts, one for the agents, installed with Terraform.
- Workload identity through OpenID Connect (IAM Roles for Service Accounts) in place of the
  address-bound secrets version 1 uses.
- The ladder's first rung becomes network policy and security groups; Fail over becomes a second
  cluster brought up from code, with data staged in the second region.
- Lessons gain three match fields: namespace, workload and image.

## Version 4: a second Kubernetes home

Not decided. This is the comparison and a recommendation.

Once version 3's charts exist, any conformant cluster is most of the way there. What is left for
each new home is the part that differs between providers: workload identity, where secrets live,
how node traffic is cut, and how data is staged for fail over.

| Candidate | For it | Against it |
|---|---|---|
| DigitalOcean Kubernetes | The simplest and least expensive managed cluster. Its customers are the companies AegisForge is for. Already first on the list of clouds for recovery. | A small share of all clusters. Fewer identity features to build on. |
| Azure Kubernetes Service | The largest managed service after Amazon's. Opens Microsoft shops. | Its buyers are mostly larger companies with security teams, who are not the first audience. The identity work is the heaviest of the four. |
| Google Kubernetes Engine | The most complete managed Kubernetes. Strong with young software companies. Workload identity is clean. | A third cloud's worth of identity and storage work for a smaller audience than Azure's. |
| k3s on Hetzner | Continues version 1's home, where there is no managed cluster. Lowest cost of all. | Self-managed, so AegisForge would also be guarding the cluster's own control plane. |

**Recommendation: DigitalOcean Kubernetes for version 4,** then Azure. AegisForge is built for
companies that cannot afford the large vendors, and that is who runs on DigitalOcean. Azure is the
more popular service overall and is the right fifth step, once there is someone to sell to larger
companies.

A caution on the numbers: by every survey we know, the managed services rank Amazon first, then
Azure, then Google, with the smaller providers well behind. We could not confirm current
percentages for each from a primary source while writing this, so none is printed here.

**Tell us which you need.** Open an issue with the label `destination`. Requests decide the order.

## Beyond the destinations

- Suggested lessons: a model proposes a lesson from repeated alerts. It fits the same tables and
  goes through the same proofs, so nothing it proposes can skip the neighbor check.
- More channels: PagerDuty, Opsgenie, Rootly, a plain webhook.
- A monthly staged attack against your own servers, with the result filed as proof.
- MySQL beside Postgres.
