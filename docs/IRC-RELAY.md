# Mirroring a KDX room into an IRC channel

`impl/kdxrelay.py` is a bot. It logs in to a KDX server as an ordinary user
and to an IRC network as an ordinary client, and repeats each side to the
other. The KDX people use KDX, the IRC people use IRC, and nobody installs
anything.

This is the feature the original had. Its chat-room settings carry *Make IRC
Gateway* — "allows a KDX chat room to become a gateway/portal to an IRC chat
room" — built into the KDX **server**. Ours is a bot instead, so it needs no
server change and works against the stock vendor server.

## Running it

    python3 impl/kdxrelay.py \
        --kdx kdx.example.net:10700 --login relay --password secret \
        --irc irc.example.net:6697 --irc-tls --channel #ourhouse

| Option | What it does |
|---|---|
| `--kdx host:port` | the KDX server |
| `--login` / `--password` | the KDX account it uses (empty = guest) |
| `--name` | what KDX users see it called (default "IRC Relay") |
| `--chat N` | which KDX room; 1 is the public one |
| `--irc host:port` | the IRC server |
| `--irc-tls` | connect over TLS, verifying the certificate |
| `--irc-password` | server password, if the network wants one |
| `--nick` / `--channel` | who it is and where it sits on IRC |
| `--log-dir` | where the bridged conversation is kept |

Give it its own KDX account rather than sharing yours: everything the relay
can do is what that account can do, and a relay does not need to be an
administrator.

## What crosses

Chat, both ways, with the speaker's name on it — `<someone> ...` in the channel,
`<ircperson> ...` in the room. `/me` crosses as an action. Long messages are
split between words rather than truncated. Everything is written to the same
log format the client and the IRC gateway use, so the bridged conversation is
readable afterwards.

Private messages, files and voice do **not** cross, and are not meant to. A
relay is one room to one channel; if you want an IRC client to be a full KDX
user, that is the other program — `impl/kdxirc.py`, `docs/IRC-GATEWAY.md`.

## Things worth knowing before you point it at a real network

- **It paces itself.** IRC servers disconnect clients that flood, so lines
  are queued and sent about one every 0.6 s. A busy KDX room will lag behind
  on the IRC side rather than get the bot killed.
- **It reconnects** on either side, with a widening delay.
- **It does not echo itself** — its own KDX id and its own IRC nick are
  ignored. But two relays bridging the same pair *would* loop, so run one.
- **Tell people.** Everything said in the room is repeated to a channel and
  the other way about, and people cannot see who is on the far side. Say so
  in the topic on both sides.
- **The channel's rules are not yours.** On a network you do not run, the bot
  is a guest: check that bots are allowed, and expect to register the nick.

## Testing it without bothering anyone

`impl/tinyircd.py` is a throwaway IRC server — registration, JOIN, PRIVMSG
and nothing else — so the relay can be exercised end to end without
connecting to somebody else's network:

    python3 impl/tinyircd.py 6667 &
    python3 impl/kdxrelay.py --kdx 127.0.0.1:10700 --irc 127.0.0.1:6667

`impl/relay_probe.py` is that as an automated check: both directions, actions,
no echo loop, long-line splitting, and recovery after the IRC server vanishes.
