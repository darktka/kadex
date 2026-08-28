# kdxd in a container

The KDX server from `rust/kdx-server`, as one static binary on an empty
image, run without privileges and with its state in an encrypted volume.
Nothing here is the vendor's; this is the daemon this tree wrote.

## Run it

```sh
cd docker/kdxd
mkdir -p secrets && chmod 700 secrets
openssl rand -base64 32 > secrets/store-passphrase
printf '%s\n' 'a-good-password' > secrets/admin-password
docker compose up -d --build
docker compose logs -f        # ends in: started on 0.0.0.0:10700 as "KDX Server"
```

Then from anywhere that can reach the host:

```sh
kdx -s HOST:10700 -l admin -p a-good-password users
```

`admin` is the owner account: it holds every privilege, bypasses the folder
ACL, and is the one that creates the ordinary accounts, classes and
newsgroups from the GUI or the vendor client. Change `--admin admin` in
`compose.yaml` to another login before the first start if you want a different
name; after the first start the store is what counts (below).

## What the two secret files are

* `secrets/store-passphrase` unlocks the store, `/var/lib/kdxd/state.kdx` on
  the `kdxd-store` volume. The file holds every account's §4.4 master key,
  which is why the daemon has no unencrypted store to offer. **Lose the
  passphrase and the accounts are gone**; keep a copy somewhere that is not
  this host.
* `secrets/admin-password` seeds the owner account on the **first** start.
  Every later start finds `admin` already in the store and logs
  `owner account "admin" is already in the store; --admin left it as it is`.
  Changing the file afterwards changes nothing — change the password from a
  client, as the owner. To start over, remove the volume:
  `docker compose down -v`.

Both are read through a flag that takes a path, never an argument: a
password on the command line is on show to every user of the host in `ps`,
and to `docker inspect`. The files are bind-mounted as they are on disk and
the daemon reads them as uid 65532, so they stay `0644` and the `0700`
directory is what keeps other users out; a file made `0600` is a file the
container cannot open.

## The share

`--root /srv/kdx` is the `kdxd-share` volume. Empty on first start, the
daemon lays out the stock folders in it. To serve an existing tree instead,
replace the volume line with a bind mount and make it the daemon's:

```yaml
    volumes:
      - kdxd-store:/var/lib/kdxd
      - /srv/my-share:/srv/kdx
```

```sh
sudo chown -R 65532:65532 /srv/my-share
```

A named volume gets that owner from the image; a bind mount keeps the host's,
which the daemon is not. Uploads land there as uid 65532.

## What "safely" means here, and what it does not

What the container adds: no root, no capabilities, no new privileges, a
read-only root filesystem with the two volumes the only writable places, a
pid and memory cap, capped logs, and a single static binary with no libc,
shell or package manager to be found in the image. What the daemon brings of
its own (see `rust/kdx-server/src/main.rs`): a per-source-address cap on
handshakes in flight with IPv6 folded to /64, a first-byte deadline, session
caps per address (32) and per account (8), a bounded outbox per peer that
drops the slow one instead of buffering without end, a 1 MiB payload cap, a
chat flood budget, a share that canonicalises every path and refuses one
that resolves outside the root, and an atomically written, encrypted store.

What none of it changes: **the wire is the vendor's 2004 cipher, not TLS**
(`rust/kdx-proto`), and a KDX client cannot speak anything else. On a LAN or
a VPN that is fine. On the open internet treat the transport as obfuscated
rather than secure: do not reuse a password that matters for a KDX account,
and prefer publishing the port on a VPN address only —

```yaml
    ports:
      - "10.8.0.1:10700:10700"
```

## Operating it

```sh
docker compose logs -f              # one line per login, logout, refusal
docker attach kdxd-kdxd-1           # the console: status, users, quit
                                    # detach with ^P ^Q — ^C kills it
docker compose restart              # abrupt by design; the store survives it
docker compose down -v              # start over: store and share both gone
```

There is no `HEALTHCHECK`: the only probe the image could run is a login,
which a fresh server (no guest account) refuses and logs every interval. The
`started on` line in the log is the sign of life; `restart: unless-stopped`
brings it back after a crash.

## Building by hand

The build context is `rust/`, so the Dockerfile is named from outside it:

```sh
docker build -f docker/kdxd/Dockerfile -t kdxd:latest rust/
docker run --rm kdxd:latest --version
```

The image is built on `rust:1-alpine`, so the binary is musl and static
whatever the host; on an arm64 host it is an arm64 image. `rust/.dockerignore`
keeps `target/` out of the context.
