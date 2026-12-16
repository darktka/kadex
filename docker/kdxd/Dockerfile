# kdxd, the KDX server from rust/kdx-server, as a container.
#
# Build context is rust/ (see compose.yaml, or the command in README.md). Two
# stages: the official Rust image on Alpine builds a static musl binary — the
# server has no dependencies outside this workspace, so nothing but musl-dev
# is needed to link it — and the result is copied onto an empty image. There
# is no shell, no package manager and no libc in what runs: the daemon, the
# command-line client for talking to it, and two directories.
#
# The two directories exist in the image so that a named volume mounted over
# either is created with the same owner. Docker copies an image directory's
# ownership into a fresh named volume; it does nothing for a bind mount, which
# is why README.md says to chown one to 65532.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# Only the server and the client: the workspace also holds a GUI and its
# toolkit, which want a display stack this image has no use for.
RUN cargo build --release -p kdx-server -p kdx-cli \
    && mkdir -p /out/var/lib/kdxd /out/srv/kdx \
    && cp target/release/kadexd target/release/kdx /out/

FROM scratch
COPY --from=build /out/kadexd /out/kdx /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/var/lib/kdxd /var/lib/kdxd
COPY --from=build --chown=65532:65532 /out/srv/kdx /srv/kdx

# An unprivileged numeric id: `scratch` has no /etc/passwd to name one, and
# the daemon never asks who it is. 65532 is the id distroless calls "nonroot",
# so a host that already reserves it for containers has nothing new to learn.
USER 65532:65532
EXPOSE 10700

# No HEALTHCHECK. The only probe this image could run is `kdx info`, and that
# is a full login: without a guest account (a fresh server has none) it is
# refused and logged as a refusal every interval, and with one it is a guest
# who appears in the user list every minute. `docker compose logs` shows the
# "started on" line; the restart policy in compose.yaml covers a crash.

ENTRYPOINT ["/usr/local/bin/kdxd"]
# The defaults compose.yaml relies on: the store on its volume, unlocked from
# the secret file, and the share on its own. `--admin` and its password file
# are added by compose (first boot seeds the owner; later boots find it).
CMD ["--store", "/var/lib/kdxd/state.kdx", \
     "--store-passphrase-file", "/run/secrets/kdx_store_passphrase", \
     "--root", "/srv/kdx"]
