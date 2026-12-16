# Using a KDX server from an IRC client

`kdxirc` is an IRC server that speaks KDX out the back. Point any IRC client at
it — irssi, WeeChat, Textual, Halloy, a phone app — and you are on a KDX
server. Rooms are channels, users are nicks, private messages are queries.

Nothing is installed on the KDX side and no server change is needed: the
gateway holds **one ordinary KDX session per connected IRC user**, so
everything it can do is something that user is allowed to do. There is no
service account with everybody's privileges and no way to act as anybody but
yourself, which is what makes it safe to point at somebody else's board.

Two implementations, same behaviour: `rust/kdx-irc` (the `kdxirc` binary) and
`impl/kdxirc.py`. The Rust one is the current one; where they differ this file
says so.

## Running it

    kdxirc --kdx kdx.example.net:10700
    python3 impl/kdxirc.py --kdx kdx.example.net:10700

It listens on **127.0.0.1:6667** by default — this machine only. `--listen
0.0.0.0:6667` lets others in; read the warning at the bottom first. (`--bind`
is accepted as well, which is what the Python calls it.)

Then, in your client, put your KDX login and password in the **server
password** as `login:password`:

    /connect localhost 6667 login:password
    /join #public

A password of `guest`, or none at all, logs in as the server's **guest
account** — the one a fresh server ships and usually calls `guest`. An *empty*
login is not a guest login and a real server refuses it with subtype `0x01`;
protocol.md §4.4's empty *password* is about the key, not the account.

## What works

| IRC | KDX |
|---|---|
| `#public` | the Public Chat every server has |
| other channels | the server's chat rooms, `/LIST` shows them |
| `PRIVMSG <nick>` | a private message |
| `/me` | KDX's action format, both ways |
| `TOPIC #chan <text>` | Set Chat Topic |
| `NAMES`, `WHO`, `WHOIS` | the room's members and the user list |
| `AWAY` | KDX's own `/away` and `/back` |
| `MOTD` | the server's greeting |
| `NICK` | Set Identity — everybody on the server sees it |
| broadcasts, kicks | a notice from the server |

`/LIST` asks the server every time rather than answering from the list it was
given at login: a room made since then would be missing, and the head count in
each record would be as old as your session.

`TOPIC #chan` with no text answers from the topic changes this session has
seen, and says *No topic is set* until it has seen one. There is nowhere to
ask — 218's answer carries a room's name, description, flags and three class
masks (protocol.md §7.6) and no topic — so a KDX client is in exactly the same
position.

Names are the awkward part. KDX allows spaces, punctuation and UTF-8 in a
display name and IRC allows almost none of it, so `-=Welcome to L00ph0le's
Lounge=-` becomes `Welcome_to_L00ph0les_Lou`. The mapping is stable for as long
as you are connected, two people who fold to the same name get `-2` after it,
and replies go back to the right person.

`PART #public` leaves the channel in your client and sends nothing: a KDX
client is in chat 1 for the life of the session (protocol.md §6.8), and a Leave
Chat for it asks the server to stop sending the one room everything assumes you
are in.

## Persistent logs

Every channel and query is appended to a plain text file under
`~/.kdx/irclogs/<server>/<you>/`, and the tail is replayed when you join:

    --- 12 earlier lines from 2026-08-20 ---
    [21:02] <wren> so the transfer worked after all
    [21:03] <KDXSIDE> yes, second time

One line per message, tab-separated, ISO timestamp first so it sorts — the same
format `kdxlog`, the client and `kdxrelay` write. A KDX server from 2004 keeps
no history; this gives you yours, on your own disk, in a format anything can
read. `--backlog N` sets how many lines come back (default 50, `0` turns the
replay off) and `--log-dir` moves them; `--log-dir=` turns logging off
entirely.

The `<you>` in the path is not decoration. The gateway holds one session per
connected person, so two of them in the same room both log it, and without it
every line lands in one file twice. A log is a record of what one client saw.

## TLS

The Python can serve TLS with `--tls-cert`/`--tls-key`/`--tls-generate`. **The
Rust `kdxirc` cannot**, and it is not an oversight: the trick that gives the
*client* side TLS without a crate — spawning `openssl s_client`, as `kdxrelay`
does — has no server-side twin. `openssl s_server` cannot be handed an
already-accepted socket; it binds a port of its own, which is a different
program and not a filter.

Put a terminator in front, which is better advice than a self-signed
certificate every IRC client refuses:

    # stunnel: TLS on 6697, plain IRC to kdxirc on 6667
    [kdxirc]
    accept  = 6697
    connect = 127.0.0.1:6667
    cert    = /etc/letsencrypt/live/HOST/fullchain.pem
    key     = /etc/letsencrypt/live/HOST/privkey.pem

**Be clear about what that protects.** TLS covers the leg between your IRC
client and the gateway. The KDX connection from the gateway onward is exactly
as exposed as it always was — protocol.md §4 is a challenge-response over a
plaintext socket, and there is no transport security in KDX at all. The gateway
says so in its MOTD to every user who connects rather than letting a padlock
imply otherwise. If it runs on the same machine as your IRC client, TLS buys
you nothing; if you reach it over the internet, it buys you the IRC half.

## If you expose it

`--listen 0.0.0.0:6667` makes the gateway reachable from outside. Every
connection then carries a KDX login and password in a server password, so:

* put TLS in front of it if it crosses a network you do not control;
* remember that anyone who reaches the port can attempt logins against the KDX
  server behind it, at whatever rate they like. `--max-clients` (default 32)
  caps how many sessions are open at once and nothing caps the attempts.

Running it bound to localhost, or on the same machine as the KDX server, is the
easy case and the one to prefer.
