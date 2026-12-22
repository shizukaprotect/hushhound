# hushhound in a container, with git for `history` and `staged`.
#
#   docker run --rm -v "$PWD:/repo" ghcr.io/shizukaprotect/hushhound history
#
# The binary is cross-compiled on the build machine, so a multi-platform build needs no
# emulation: the final stage only copies files.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$VERSION" -o /out/hushhound .

# Debian with git (an official image); hushhound itself needs nothing else.
FROM buildpack-deps:bookworm-scm
COPY --from=build /out/hushhound /usr/local/bin/hushhound
# A mounted repository belongs to another user; let git read it anyway.
ENV GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=*
WORKDIR /repo
LABEL org.opencontainers.image.source="https://github.com/shizukaprotect/hushhound" \
      org.opencontainers.image.description="Secret scanner for code, git history and commits" \
      org.opencontainers.image.licenses="MIT"
ENTRYPOINT ["hushhound"]
CMD ["scan"]
