# The Rust port

A port of `impl/` to Rust, for the reason the project exists in the first
place: KDX was a thing you downloaded and ran, and a single binary with no
runtime is that. Decided in `IDEAS.md` §8; started 2026-08-21.

## Where it is

```
rust/
  kdx-proto/   cipher, key schedule, framing        <- done
  kdx-net/     handshake, connections, messages     <- done (client path)
  kdx-cli/     a scriptable client                  <- done
  kdx-server/  the daemon                           <- next
  kdx-server/  the daemon
  kdx-gui/     winit + softbuffer + a port of kdxui
```

`kdx-net` logs in to the vendor's own 2004 server: `cargo test -p kdx-net
--test live -- --ignored` does it against a real `KDXServer.lexe`, and the
file says how to start one. What is proven is the **client** path, and `kdx-cli` proves most of it against
the vendor's own server: users, server info, chat both ways, the news board
including a post that survives a round trip, file listings, and **downloads
that are byte-exact by md5** - including a name with spaces, accents and `№`.
So the transfer path (§7.4) is no longer just loopback-tested.

Still unproven: the **voice** link (§9.2) and the **tracker** link (§7.9a) -
`kdx tracker` fails cleanly against a server because a server is not a tracker,
and no tracker has been available to point it at. The DCC *peer* direction is
also unproven, and it is the one place the story-position correction changes
observable behaviour, since a spec-following peer may demand a position our
Python would never have picked.

One weakness worth stating because a green test run hides it: the client
checks the accept **one byte deep**. A peer holding no key at all completes
our handshake and fails only on the first real frame.

## No dependencies, on purpose

`kdx-proto` has none, including for SHA-1, which is forty lines of a published
standard carried in `src/sha1.rs`. A KDX binary that needs a package manager to
build is not the thing being aimed at. The GUI crate will need `winit` and
`softbuffer` and nothing else.

## How it is checked

Three layers, weakest to strongest:

1. **Round trips.** Encrypt then decrypt, encode then decode. Catches nothing
   but self-consistency, which is why it is not the point.
2. **Vectors from the Python** (`tests/vectors.txt`). `impl/kdx/` is checked
   against the vendor binaries in *both* directions - our client drives their
   server, their client drives our server - so agreeing with it is not
   agreeing with ourselves. Regenerate with `python3 rust/gen_vectors.py`.
3. **A real captured session** (`tests/capture.txt`), and for `kdx-net` a
   **live login** to the vendor's server. A session context and
   the frames that went with it, produced by the vendor's own binaries. The
   Rust decodes the 576-byte user-list frame and finds inside it the exact
   payload the vendor client logged building.

`tests/capture.txt` is **gitignored**, like `captures/` itself: those are the
vendor's bytes and this repository does not redistribute them. The test says
`SKIP` when it is missing rather than passing quietly.

    cargo test              # all of the above
    cargo clippy --all-targets

## Porting rules

* **`protocol.md` stays the specification.** The Python was written from it;
  the Rust is a port of that Python, which is not the clean-room boundary -
  the boundary is between vendor *analysis* and any implementation, and both
  implementations sit on the far side of it.
* **Constant tables ship as data.** `kdx-proto/tables/*.bin` are the vendor's
  constants the way a CRC polynomial is a constant. The two JSON tables in
  `impl/kdx/tables/` become `.bin` here so the crate needs no JSON parser.
* **Anything the port gets wrong must fail loudly.** `decode` returns `None`
  rather than a half-read frame, and a header length that overruns its frame
  is refused - that field arrives from the network.
