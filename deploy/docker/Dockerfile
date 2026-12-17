# syntax=docker/dockerfile:1
# The web bundle is platform-independent: build it on the host platform so a
# multi-arch build never runs npm/vite under QEMU emulation (the arm64 leg of
# the CI docker job took >10 min emulated versus ~1 min native).
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914 AS webbuild
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ .
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=webbuild /src/web/dist ./web/dist
# An empty /data, made here so the final stage can copy it with the server's
# own user and mode: a named volume then takes that ownership the first time
# it is mounted, and serve can write its database without a chown (docs
# spec DL1).
RUN mkdir -p /empty-data
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -tags withui \
    -ldflags "-s -w -X github.com/ATGPlatforms/amberwall/internal/version.Version=$VERSION -X github.com/ATGPlatforms/amberwall/internal/version.Commit=$COMMIT" \
    -o /out/amberwalld ./cmd/amberwalld

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev COMMIT=unknown
COPY --from=build /out/amberwalld /amberwalld
COPY --from=build --chown=65532:65532 --chmod=0700 /empty-data /data
# A published image is a binary distribution: the AGPL and the licences of
# everything compiled or bundled into it travel with it (docs spec DL1/DL8).
COPY --from=build /src/LICENSE /src/NOTICE /src/THIRD_PARTY_NOTICES.md /usr/share/doc/amberwall/
LABEL org.opencontainers.image.title="Amberwall" \
      org.opencontainers.image.description="Amberwall watches a MikroTik router for a household: devices, DNS protection, rules and remote access." \
      org.opencontainers.image.source="https://github.com/ATGPlatforms/amberwall" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"
# Distroless has no shell and no curl, so the binary is its own health probe
# (docs spec DL1): amberwalld healthcheck resolves the address serve uses and
# asks GET /healthz over TLS, skipping verification of its own certificate.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
    CMD ["/amberwalld", "healthcheck"]
VOLUME /data
ENV AW_DATA_DIR=/data
EXPOSE 8443
ENTRYPOINT ["/amberwalld"]
CMD ["serve"]
