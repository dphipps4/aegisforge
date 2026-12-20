# Falco, as pinned, plus the one script that lets it test a candidate set of rules itself.
# Nothing about Falco changes: the script runs beside it and then Falco starts as it always did.
FROM falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e
COPY --chmod=0755 deploy/images/aegis-rules.sh /usr/local/bin/aegis-rules
COPY --chmod=0755 deploy/images/falco-start.sh /aegis-start.sh
ENTRYPOINT ["/bin/sh", "/aegis-start.sh"]
CMD ["/usr/bin/falco"]
