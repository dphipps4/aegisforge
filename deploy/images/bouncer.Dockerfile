# CrowdSec's firewall bouncer, as pinned: the part that ENFORCES a ban. The engine decides that an
# address is banned; on every host that runs this, the host's firewall then refuses that address.
# Build from the repository root:  docker build -f deploy/images/bouncer.Dockerfile .
#
# CrowdSec publishes the bouncer as a program and not as an image, so this image is the program,
# fetched by its release and held to the checksum that release states (v0.0.38), beside a start
# script. The program is statically linked and fills two nftables sets by itself. The rules that
# use those sets are the start script's (see it for why), so the image carries nft, and nothing else:
# no iptables and no ipset.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS fetch
ARG TARGETARCH
ADD --checksum=sha256:3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e \
    https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/v0.0.38/crowdsec-firewall-bouncer-linux-amd64.tgz /fetched/amd64.tgz
ADD --checksum=sha256:5da2f17c05d042748fbc8eed9b8c3dfaeeac571c81b087a600fa2ba226c2116c \
    https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/v0.0.38/crowdsec-firewall-bouncer-linux-arm64.tgz /fetched/arm64.tgz
RUN tar -xzf "/fetched/$TARGETARCH.tgz" -C /fetched --strip-components=1 \
 && install -m 0755 /fetched/crowdsec-firewall-bouncer /crowdsec-firewall-bouncer

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables
COPY --from=fetch /crowdsec-firewall-bouncer /usr/local/bin/crowdsec-firewall-bouncer
COPY --chmod=0755 deploy/images/bouncer-start.sh /aegis-start.sh
ENTRYPOINT ["/bin/sh", "/aegis-start.sh"]
