FROM scratch

ARG TARGETOS
ARG TARGETARCH

LABEL org.opencontainers.image.source=https://github.com/rknightion/openbao-plugin-secrets-cloudflare
LABEL org.opencontainers.image.licenses=BSD-3-Clause
LABEL org.opencontainers.image.description="OpenBao secrets engine for scoped, short-lived Cloudflare API tokens"

COPY dist/openbao-plugin-secrets-cloudflare_${TARGETOS}_${TARGETARCH} /openbao-plugin-secrets-cloudflare
COPY LICENCE.md NOTICE /

ENTRYPOINT ["/openbao-plugin-secrets-cloudflare"]
