# Roadmap

AegisForge grows one destination at a time. Each version is the whole product on that destination:
the three detectors, the tuning tables, the console, the alert channels, the response ladder and the
timed recovery drill. A version is finished when its drills pass there, not when the code compiles.

| Version | Where it runs | How it runs | Where the keys live | State |
|---|---|---|---|---|
| 1 | Hetzner Cloud | Docker Compose on three servers | HashiCorp Vault | Building now |
| 2 | Amazon Web Services (AWS) | EC2 or ECS | [AWS Key Management Service](https://aws.amazon.com/kms/) (KMS) | Next |
| 3 | AWS | Kubernetes, which Amazon calls EKS | AWS KMS | After version 2 |
| 4 | Google Cloud (GCP) and Azure | Kubernetes: GKE and AKS | Each cloud's own key service | After version 3 |

## Version 1: Hetzner

Three servers on a private network: `web`, `data` and `security`. Every part runs as a container
under Docker Compose.

- CrowdSec, Falco and Wazuh, tuned from tables in your own Postgres.
- The console, with Google sign-in.
- ntfy, Slack and Better Stack channels, each independent.
- The ladder: Block and Read-only by themselves, Rotate and Fail over on your word.
- Vault for every credential. No password is typed or stored on a disk.
- A monthly recovery drill that rebuilds the data server in a second location, timed by stage.

Hetzner has no key service of its own, so HashiCorp Vault does that job: it holds every key and
credential. Known limit: with no cloud key service to unseal it, Vault's unseal key is delivered
into memory by the operator at start. A restart of the security server needs the operator once.

## Version 2: Amazon Web Services

The same product on EC2 virtual servers, or as services on ECS. What changes, and only this:

- `infra/aws/` beside `infra/hetzner/`: a VPC, three subnets, security groups, three instances.
- [AWS Key Management Service](https://aws.amazon.com/kms/) (KMS) holds the keys. Vault unseals
  itself through it, which removes version 1's known limit.
- On ECS, each part becomes a task definition in place of a Compose file. Falco watches the
  kernel, so it needs EC2 capacity under the cluster.
- Evidence and backups go to S3 with object lock, in place of the Storage Box.
- Fail over rebuilds in a second region from an image and the S3 copy.
- Optional: point the Postgres parts at Amazon RDS. The Read-only rung works the same way, since
  it moves group memberships and needs no superuser.

Everything above the servers already reads only four values (three private addresses and the
network range), so the detectors, the tuning, the console and the channels do not change.

## Version 3: Kubernetes on AWS (EKS)

The product for a cluster, where a "server" is a node and a "program" is a container in a pod.

- Falco as a DaemonSet on every node; the Wazuh agent the same way; CrowdSec at the ingress.
- One Helm chart for the security parts, one for the agents, installed with Terraform.
- Workload identity through OpenID Connect (IAM Roles for Service Accounts) in place of the
  address-bound secrets version 1 uses.
- The ladder's first rung becomes network policy and security groups; Fail over becomes a second
  cluster brought up from code, with data staged in the second region.
- Lessons gain three match fields: namespace, workload and image.

## Version 4: Kubernetes on Google Cloud and Azure

Google Kubernetes Engine (GKE) and Azure Kubernetes Service (AKS).

Once version 3's charts exist, any conformant cluster is most of the way there. What is left for
each cloud is the part that differs between providers: workload identity, where the keys live
(Google Cloud KMS, Azure Key Vault), how node traffic is cut, and how data is staged for fail over.

Other Kubernetes homes, DigitalOcean among them, are not planned for now.

**Tell us which you need.** [Open an issue](https://github.com/dphipps4/aegisforge/issues/new/choose)
and choose **Request a destination**. Requests decide the order.

## Beyond the destinations

- Suggested lessons: a model proposes a lesson from repeated alerts. It fits the same tables and
  goes through the same proofs, so nothing it proposes can skip the neighbor check.
- More channels: PagerDuty, Opsgenie, Rootly, a plain webhook.
- A monthly staged attack against your own servers, with the result filed as proof.
- MySQL beside Postgres.
