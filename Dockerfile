FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS go-toolchain
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS node-toolchain
ADD --checksum=sha256:9128cfe26aee0c99f4fc68c15c6b8b12309a68be0de2c012cdfea2a463cb722f https://registry.npmjs.org/corepack/-/corepack-0.36.0.tgz /tmp/corepack.tgz
RUN npm install --global --offline --ignore-scripts /tmp/corepack.tgz

FROM --platform=$BUILDPLATFORM debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05 AS builder
COPY --from=go-toolchain /usr/local/go /usr/local/go
COPY --from=go-toolchain /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=node-toolchain /usr/local/bin/node /usr/local/bin/node
COPY --from=node-toolchain /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/corepack/dist/pnpm.js /usr/local/bin/pnpm
ARG LLVM_VERSION=23
ENV PATH="/usr/local/go/bin:${PATH}" \
    CLANG=clang-${LLVM_VERSION} STRIP=llvm-strip-${LLVM_VERSION} LLVM_OBJDUMP=llvm-objdump-${LLVM_VERSION} \
    CC=/usr/local/bin/dae-musl-cc CGO_ENABLED=1
WORKDIR /build/
# The Debian image records the signed archive snapshot used to produce its rootfs.
RUN set -eu; \
    sources=/etc/apt/sources.list.d/debian.sources; \
    snapshot=$(sed -n 's|^# http://snapshot.debian.org/archive/debian/|https://snapshot.debian.org/archive/debian/|p' "$sources"); \
    test -n "$snapshot"; \
    printf 'Types: deb\nURIs: %s/\nSuites: forky\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\nCheck-Valid-Until: no\n' "$snapshot" > "$sources"; \
    printf 'Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";\n' > /etc/apt/apt.conf.d/80ca; \
    apt-get -o APT::Update::Error-Mode=any update && apt-get install -y --no-install-recommends \
        "clang-$LLVM_VERSION" "llvm-$LLVM_VERSION" "lld-$LLVM_VERSION" binutils ca-certificates curl git libatomic1 make xz-utils \
    && rm -rf /var/lib/apt/lists/*
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
# Initialize submodules in the build context before running docker build.
COPY third_party ./third_party
RUN go mod download
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY web/package.json ./web/package.json
RUN pnpm install --frozen-lockfile
ARG TARGETARCH
ARG TARGETVARIANT
COPY scripts/setup-musl.sh scripts/setup-mips64-softfloat.sh scripts/musl-cross.sha256 scripts/
RUN cc=$(GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" scripts/setup-musl.sh /opt/dae-musl) \
    && ln -s "$cc" "$CC"
COPY . .
ARG VERSION=unstable-0.nogit
ARG SOURCE_DATE_EPOCH
RUN export GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" \
    && GOWORK=off make OUTPUT=dae VERSION="$VERSION" GOFLAGS="-buildvcs=false" STATIC=y PLUGINS_CONFIG=plugins.cfg.example \
    && scripts/check-static.sh dae

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY --from=builder /build/dae /usr/local/bin/dae

ENTRYPOINT ["dae"]
CMD ["run", "-c", "/etc/dae/config.dae"]
