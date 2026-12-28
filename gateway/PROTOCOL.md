# Bazarish gateway protocol

Version 1.

## Scope

The wire protocol between a Bazarish client whose own I2P router is switched off
and a `bazarish-gateway` daemon that runs one for it. It covers the transport,
the authentication, the session, the framing and every operation the client's
transport seam (`RouterBackend`, `EndpointBackend`, `StreamBackend`) has to
answer.

It does not cover the daemon's configuration or deployment, nor what the client
draws on screen.

## What the gateway is

A gateway is a host with an I2P router that a client borrows over the network.
It is a **client-side abstraction**: it carries no account and keeps nothing
once a session has expired. A server its operator also runs may be linked to it
(The server link, below), and nothing else ties it to one. The case it
exists for is a self-hoster running one for himself and the people who already
trust him, and the platform it matters on is mobile, where a full router costs
battery, netDb and tunnels the device would rather not pay for.

It is a third backend beside the embedded engine and SAM, chosen by
`RouterConfig::backend`, and nothing above the transport seam changes.

## Trust

The operator of a gateway sees:

- every destination the client dials, and every address the client publishes,
- which of its own users are talking to each other, since it connects them,
- the keys of every destination the gateway operates, because it mints them,
- for each day the client shows or watches presence through it, the day's
  presence address as a delegation, the account's reader secret for the day and
  the day's reader keys of up to 100 contacts (Presence, below),
- the timing and the volume of all of the client's I2P traffic,
- the client's IP address,
- the torrents the client shares and fetches through it, the bytes of a plain
  torrent, and the ciphertext of an encrypted one (Torrents, below).

The key of an encrypted torrent never leaves the client, so the operator does not
see what an encrypted torrent holds.

An operator who runs a Bazarish server as well links the gateway to it, and
then nothing between the two enters I2P: a dial to the server's facade or to
any destination its server-core serves goes over pinned TLS to that service
(The server link, below). The server sees the gateway where it would have seen a
tunnel, and the client learns that its destination was routed by the gateway
(`localRoute`, below). It is a route between two things one operator owns; a
gateway somebody else runs carries the flow over I2P because it has no such
route to give.

A client learns which of the hosts it dials this gateway reaches without I2P:
`localRoute` says so for a destination made for one target, and such a dial
answers sooner than one over tunnels. So a user can tell that a contact's
address is published through the same gateway, or served by the server linked
to it (A destination for one host, below).

The operator does not see: the account identity keys, the profile database, the
message content (end to end encrypted above this layer), or the master key of
the account's serving destination.

What the client asks of the alias registry and of the servers it manages goes
sealed to keys the client holds pinned, and what it delivers carries a MAC the
operator cannot make, so the operator can drop such traffic but neither read nor
change it. Two things rest on the operator's honesty, because nothing in the
protocol can stand behind them: the nodes of the bot and group catalog, which
are anonymous by design, so an operator can answer as every node and read the
searches; and the network database a reseed hands the router, which the
operator could make up to watch or isolate the client, though not to answer as
another destination, every lease set being signed by its destination's key. A
gateway is a service its user chose to trust; a personal one is the safe case.

Turning the gateway on is therefore an explicit, informed choice, and the one
invariant the protocol keeps is narrow and exact:

> **No key the client owns is ever sent to the gateway, except the presence keys
> of one day and the keys of a torrent's own destination, and every destination
> the gateway mints is one-time.**

The client's durable key material is the account identity and the master of its
serving destination. Neither is ever operated locally, so neither has any reason
to travel. Everything the client does operate is minted for a single use and
discarded with it: the facade link, a lookup, an outbound lease, a device
pairing and the media destination of a call.

A torrent's destination serves that torrent alone. The gateway mints it, from
the destinations it opens ahead, and hands its keys to the client; a torrent the
client opens again after a restart sends them back. The keys travel because the
message that offers the file names that destination for as long as the file is
seeded, which outlives a session. With them the operator can run that
destination and serve what the torrent serves, which is the ciphertext the client
gave it.

Presence is the other exception, and it travels because presence cannot work without
it: a lease set readable only by named contacts is read by the router that looks
it up, which here is the gateway's. Every presence key is derived on the device
from the account's presence seed for one UTC day (`docs-main/Presence.md`), and
the seed never travels. What the operator holds is bounded by the day:

- With the delegation it can run the day's presence address until the
  delegation ends, and so keep it silent: contacts then see the account offline.
  Once the client stops renewing it, the gateway cannot raise the address again,
  and contacts stop looking for it when the day ends. It cannot answer for the
  account either, since every answer is sealed under a key agreed inside a
  request sealed to the account's sealing key, which never travels.
- With the reader list it learns the day's reader keys of up to 100 contacts.
- With the account's reader secret for the day it can read that day's lease set
  of every contact who lets this account see their presence, and so see when
  each of them is online that day. It opens no other day's.

## Transport

| | |
|---|---|
| Transport | One WebSocket, over `https` or plain `http`, to a host named by a name, an IPv4 address or an `[IPv6]` address. TLS, where there is any, is cover, and nothing in the channel rests on it. When the link carries a `pin`, the client checks the front's certificate against it in the handshake, before it sends the request that holds the secret path, and ends the connection on another one |
| TLS | The client's handshake is a browser's: Chrome's ClientHello (GREASE, extension order drawn per connection, ECH GREASE, brotli certificate compression, X25519MLKEM768, Trust Anchor IDs). A WebSocket offers ALPN `http/1.1` alone, a decoy connection `h2,http/1.1` with ALPS, as Chrome does; the front answers `http/1.1`, and a client refuses a front that chooses `h2`. Sessions resume per host, port and pin. The certificate is ECDSA or RSA, which Chrome's signature algorithms cover |
| Frames | Binary only. A text frame closes the socket with 1003 |
| Server authentication | The gateway's own hybrid key. The link carries its fingerprint, and the gateway proves it in the handshake (The channel, below) |
| Client authentication | The secret path. A client is given the gateway in one link, `https://bazari.sh/#gateway?v=1&url=<secret URL>&fp=<fingerprint>`, with `&pin=<pin>` when the front's certificate is known: 64 lowercase hex digits, SHA-256 XOR SHA3-256 of its SubjectPublicKeyInfo in DER. A link with a `pin` that does not read, or with one over plain `http`, is refused |
| Headers | None of this protocol's own. The client sends Chrome's upgrade request: its headers, in its order, with a User-Agent of the platform the client runs on |
| Keepalive | The client probes once it has sent nothing or heard nothing for a wait drawn uniformly, afresh each time either side sends, in `kForegroundKeepaliveMin`..`kForegroundKeepaliveMax` while the app is in front and its screen is on, else in `kBackgroundKeepaliveMin`..`kBackgroundKeepaliveMax`; the wait is drawn again when that changes; a probe is a filler record that asks for an answer (Padding), and nothing heard within `kProbeTimeout` of it ends the socket. The gateway never probes: it answers a probe at once with a filler of its own and closes a socket it has heard nothing on for `kSilenceLimit`. Neither end sends WebSocket pings |

### Getting in, and not getting in

The gateway lives at a path nobody guesses. Anything off that path gets the same
404 as everything else on the host, produced by the same handler in the same
time: a 404 that arrives faster, or later, or a byte shorter when the path is
nearly right is an oracle, and an oracle turns a secret path into a search.

**The gateway is answerable for this on its own.** It emits one 404, from one
template, in one time, for every request that is not on its path, and it does
not rely on anything in front of it to have refused first.

The gateway's own check of its public addresses opens a WebSocket on the secret path with
`?check=<token>` in the target, 32 hex digits drawn for that one check. The socket is served
as any other; the token only tells the gateway that its own request came back. A client
sends no query there but a decoy's.

A request target over 8 KiB and a cross-site write (a `POST` with
`Sec-Fetch-Site: cross-site`) are refused before the path is looked at, on every
path alike, with that same 404. Every answer, the WebSocket upgrade included,
carries the configured `Server` header.

Everything that is not the gateway is the **operator's front**, and it can be
whatever they like - a real site, a holding page, a `proxy_pass` to somebody
else's site entirely. The gateway occupies one unguessable path on a host that
is otherwise honestly whatever it claims to be.

Over plain `http` the path is in the request line for anybody on the wire to
read, and over `https` by a link without a `pin`, for anybody who sits in
the middle. The path lets its holder **use** the gateway; it does not let anybody read a session, which the channel below keeps to the
two ends.

### The channel

Every socket opens the same way, so a watcher cannot tell a new session from a
returning one:

1. **The card.** The gateway speaks first: its card - its sealing key, signed by
   its identity - and 16 random bytes of this socket alone, padded with a random
   number of bytes and sealed under a key derived from the fingerprint in the
   link (`Cover`). Without the link the
   bytes are noise; with it, the client checks the signature against the
   fingerprint, and a card that is not the link's gateway's ends the socket
   ("not the gateway the link names").
2. **Joining a live session**, when the client holds one: a one-time **ticket**
   the gateway issued, then a record under keys derived from the session key and
   that ticket. The gateway answers a record that the client opens - or, for a
   ticket it does not hold, noise of the same length, which the client cannot
   open and takes for a session that is gone.
3. **Or a new session:** the client makes a hybrid key for this session alone,
   seals it with the socket's 16 bytes to the card's key with random padding, and
   sends it. A hello that carries another socket's bytes is not one, so a hello
   seen once cannot open a session again. The gateway
   answers, sealed to that key and signed by its identity: a fresh session key
   (ChaCha20-Poly1305, 32 bytes), the salt of this socket and `kTicketsHeld`
   tickets. A client whose join was refused does this on the same socket.

From then on every message is a **record**: the frame of this protocol, whole and
padded (Padding, below), under ChaCha20-Poly1305 with keys derived (HKDF) from the
session key, the socket's salt or ticket and the direction, the nonce being a
count of records in that direction and never on the wire. Type, identifiers and
session are inside; outside there is a length. A record that does not open, or
whose padding does not read, closes the socket. No WebSocket message is longer
than `kMaxPaddedBytes` + 16, the three messages of the handshake included.

### Padding

Both ends pad every record, on the control socket and on every flow socket. The
plaintext of a record is:

| Bytes | Field |
|---|---|
| 1 | Flags. Bit 0: the client is active (Cover). Bit 1: a probe, which the other end answers at once with a filler. The other bits are zero, and the gateway sends zero |
| 2 | The frame's length, big-endian |
| that length | The frame |
| 2 and the length they name, again | Further frames, on a media socket only (Media pacing) |
| the rest | Zeros |

A length of zero, or the end of the plaintext, ends the frames. A record with
no frame at all is a filler.

A frame that fits, with the three bytes before it, in `kRecordPadCeiling` gets a
total length drawn from a log-normal of median `kRecordPadMedian` and sigma
`kRecordPadSigma`, drawn again until it lies between the larger of
`kRecordPadFloor` and its own length, and `kRecordPadCeiling`. A longer frame,
which is stream data, gets its own length and a further log-normal amount of
median `kBulkPadMedian`, sigma `kBulkPadSigma`, at most `kBulkPadMax`.

Every frame the channel carries while the client is idle - a credit, an
`endpoint-status`, a datagram of a destination that is not a call's, the piece
of a mail wait's answer - and the request of a held mail wait fit under the
floor, so for all of them the length of the record has one distribution and
tells nothing of the frame inside. Above the floor a length says only that the
frame is at least that long. The spread, 1.5 to 4 KB, is the size of a
browser's requests and of small objects on one host; the values are starting
points from published web traffic models, not fitted to a capture.

A datagram (`raw-send`, `raw-recv`) on the socket of a realtime `raw` endpoint,
which is a call's media, is padded and timed differently (Media pacing). Every
other frame on that socket is padded as above.

### Media pacing

On the socket of a realtime `raw` endpoint each end sends records in **slots**,
not when a datagram is handed to it. Which socket is paced follows from the
endpoint the socket was attached to (`realtime` in `endpoint-create`): the
client paces from the moment it attaches the socket, the gateway from the moment
it reads `attach`.

The slots run through **regimes**. A regime lasts a time drawn uniformly in
`kMediaRegimeLeast`..`kMediaRegimeMost` and draws, each uniformly:

- the lowest gap between two slots, in `kMediaGapFloorLeast`..`kMediaGapFloorMost`;
- the highest gap, between the lowest plus `kMediaGapWidthLeast` and
  `kMediaGapCeiling`;
- the share of empty slots that carry a filler, in 0..`kMediaFillerShareMost`;
- the span of voice padding, in `kMediaPadSpanLeast`..`kMediaPadSpanMost`.

Each gap is drawn uniformly between the regime's lowest and highest, from the
moment the slot was taken, and nothing queued moves a slot. A slot carries the
oldest queued datagrams, up to `kMediaFramesPerRecord` of them in one record.
A slot with none queued carries a **filler**, a record with no frame, at the
regime's share, and otherwise sends nothing. The receiver drops a filler.

A datagram waits at most one gap, `kMediaGapCeiling`, as long as no more than
`kMediaFramesPerRecord` arrive within a gap, which holds for one Opus frame every
20 ms and for two handed over at once every 40 ms. Over a simulated ten-minute
call one end adds, for one frame every 20 ms, 10 ms at the median, 30 ms at p99
and 35 ms at most; for two frames every 40 ms, 10, 30 and 36 ms. A datagram
crosses two paced sockets, the sender's and the receiver's. The record times
carry no rhythm of the voice: their autocorrelation in 5 ms bins at 20, 40 and
60 ms stays within 0.04 of zero, and within 0.03 for the voice records alone
when the frames come every 20 ms, where records sent at the voice's own times
show 0.26. When the frames come in pairs every 40 ms, the voice records alone
show -0.10, 0.06 and -0.05: the pairs' own rhythm.

A queue holds at most `kMediaQueueLimit` datagrams; one more drops the oldest,
and the drop is counted and logged. While more than `kMediaBacklogBytes` the
socket has been handed have not left, an empty slot sends nothing: the link is
then slower than the slots, TCP sets the timing, and a filler would only
lengthen the queue in front of the next voice frame.

A `raw-send` on a paced socket to the host the `raw-send` before it on that
socket named goes with a host length of zero and no host. The receiver puts the
host back before it reads the frame, and closes a socket whose first `raw-send`
names no host. The first `raw-send` names its host in full.

A voice record of n frames has a plaintext length drawn uniformly from
n x `kMediaPadPerFrame` to the regime's span above it, drawn again from its own
length up when the frames are longer; a record that does not fit there is padded
as any other. `kMediaPadPerFrame` lies above the longest voice frame with its
host elided, a 150-byte Opus frame. A filler's length is, with chance
`kFillerVoiceLike`, drawn as a voice record of one or two frames is, and
otherwise log-uniformly in `kFillerLeast`..`kFillerMost`. Every voice length is
then a length a filler takes, and 57% of fillers lie in a voice band; a length
outside the bands marks a filler.

Over a simulated ten-minute call, counting the TLS and WebSocket headers, a
media socket carries for one frame every 20 ms 14.1 KB/s on average, per second
12.1 at p5, 13.7 at p50 and 17.0 at p95; for two frames every 40 ms 15.4 KB/s,
11.2, 15.0 and 21.3. The rate of 5-second windows varies by a factor of 1.27 and
1.72 between p5 and p95.

A slot replaces the keepalive on such a socket while the call lasts. The call's
own keepalive, an empty datagram every 500 ms of silence, travels end to end
over I2P, tells the far end the call is alive, and is carried in a slot like
any other datagram.

A probe and its answer are fillers whose lengths are drawn, each on its own, as
that of a record with a frame under the floor is, so a socket kept alive looks
like one that carries a status or a mail wait. The gateway keeps the last flags a
session's client sent in a record: while they say idle, it
sends `endpoint-status` only when `ready` changes, and the counts that changed
meanwhile follow once the client is active again.

The session key belongs to the session and stays until the session ends. Every
socket the client opens for it - the next control socket, a flow socket, a
socket after a drop within `kSessionTtl` - joins with a ticket, and the gateway
tops the tickets back up in a `tickets` frame after `ready` and after `attach`,
so a ticket is never used twice and two sockets of one session share nothing a
watcher can see. A session that has gone means a new handshake, a new key for
the client's new session, and `"resumed": false`.

## Sessions

A socket is not a session. A session is what holds the destinations, and it
outlives the socket that opened it, because the connection this protocol was
written for is a phone's.

- A handshake makes a session, with its key and its first tickets (The channel,
  above). The path is all that lets a client make one.
- Every later socket of the session joins it with a ticket: the ticket names a
  session and the record under it proves the session key, so a ticket alone
  opens nothing.
- While a socket is attached, the session does not expire. When the socket
  drops, the session lives `kSessionTtl` longer, and a socket joined within
  that window rejoins it with every destination and stream still standing.
- A session that expires takes its destinations and streams with it, and its
  tickets stop naming anything. The next socket is refused its join, makes a new
  session with a new key, and the client treats it as a router that restarted.
- A second **main** socket of a live session replaces the one there, which is
  closed. A socket that has not noticed it is dead must not be able to hold a
  phone out of its own session. Flow sockets are additions, not replacements.
- The session key and the tickets live in memory only, at both ends.
- A client that stops its router stops its destinations first, and drops the
  session key and its tickets: the term a session gets is for a connection that
  broke, not for somebody who has just turned I2P off and would not expect his
  addresses to stay published and reachable for five minutes more.
  The main socket closes once the `endpoint-stop` frames queued on it are
  written, and the client waits for that at most 200 ms: a stop does not hang
  on a link that has stalled.

## Sockets

A session has one **main** socket and a socket of its own for every heavy flow:
each call's media and each device pairing. A client in a call holds two.
Torrents ride the main socket: their `storage-*` frames are control frames.

| Socket | Carries |
|---|---|
| main | The handshake, every control frame, and the data of any stream that has no socket of its own |
| a flow socket | One destination's traffic: a `raw` endpoint's datagrams, or every stream on a destination raised for a device pairing |

A WebSocket message cannot be interleaved with another, and the delay is anyway
not the message but the queue behind it. A socket of its own gives a flow its
own queue, its own kernel buffer and its own losses, so a call waits for its own
packets and not for anything else the session moves.

### Attaching

A flow socket joins the session with a ticket, and its first frame is `attach`
naming the endpoint id of the destination it serves. There is no second
handshake and no second session. A socket that opens with `hello` is the main
one; a socket that opens with `attach` is a flow's. The gateway answers `ok`; an
id that names no destination of the session is refused. Datagrams are not
replayed, and the streams of the destination keep their counts on the session.

A flow is attached **when it is created** and not afterwards. What is attached
is the **destination**, not the stream: a client raises a destination of its own
for each file it sends or fetches, so the code that creates it knows what it is
for, and a socket taken at that moment has nothing in flight to reorder.
Everything on that destination then rides it.

A stream on a shared destination - a facade link, a lookup - stays on the main
socket. Those are a request and an answer, and a connection each would be a
connection for nothing.

The counts make a
move lossless; they do not make it ordered. Frames already queued on the socket
being left arrive behind frames on the one being joined, and for a stream that
is a corrupted transfer rather than a slow one; this wire carries no sequence
number to order a live move. A realtime endpoint takes
its socket at creation, before there is anything to reorder; a stream stays
where it started. What `attach` is for, then, is a socket that died and is being
replaced - where there is nothing in flight on the old one because there is no
old one.

### Losing one

- **A stream** whose socket drops falls back to the main socket until the client
  attaches a new one. A transfer slowed by sharing a queue is better than a
  transfer stopped.
- **A realtime endpoint** whose socket drops has its datagrams dropped until the
  client attaches a new one. Audio that arrives late has already been played
  past, and putting it behind a file to arrive later still helps nobody. The
  client attaches one again by itself, without being asked and without being
  told the lane went: it owes itself a lane for every destination that asked for
  one, whether the lane died or never opened, and a lane nobody takes again is a
  call that is silent for the rest of its life.
- **The main socket** dropping costs the session nothing while a flow socket is
  still up: the session lives while **any** socket is attached, and the five
  minutes begin when the last one drops.

A client may hold `kMaxSocketsPerSession` at once; beyond that the gateway
answers `refused` - and the destination that was refused a lane keeps asking for
one, so it gets its own queue as soon as there is room. It keeps two of them back
for control: the socket it has, and the one that replaces it before the gateway
has noticed the first go. A session filled to the limit could not be handed a new
control socket at all. The client asks for a refused lane again when something can
let it: a socket of the session drops, a `tickets` frame arrives, a new main
socket is ready, or the link comes back. A flow socket that the gateway answers
with a new session instead of a join finds the session gone, and its destination
is lost. A data frame for a flow that is not attached to the socket it
arrived on is refused with `wrong-lane`: a lane that
works by accident is one that stops working under load, which is exactly when it
was supposed to matter.

### What this costs

Every flow socket is a TLS handshake before its first byte, so the gateway
offers session tickets and the client reuses them; without that a call
pays a full handshake to start. And a fresh connection starts in slow start,
which for a transfer over I2P is hidden behind the tunnels but for one
short-circuited inside the gateway is the first thing the sender feels.

There is also something to give up. One connection hid how many things a client
was doing at once; a connection per flow counts them for anyone watching the
clearnet leg, and the moment each one opens and closes says when a call started
and when a transfer did. The traffic pattern told most of that already - fifty
small packets a second is a call and nothing else looks like it - so what is
lost is the last of a thin cover, not a real one. It is still a loss, and it is
the price of the queue.

On the main socket the writer keeps one frame outstanding and sends control
frames before the data of any stream still riding it.

## Cover

Everything above is encrypted, so an observer of the clearnet leg sees only
three things: how long a connection lives, how many bytes go each way and when,
and how many connections there are. One WebSocket carrying a trickle of small
messages for six hours is not what a browser does, and that shape is the whole
of what a watcher needs.

What is done about it depends on whether the user is at the device.

### Activity

The client is **active** while its window is in front, the screen is on and the
user's last input is newer than `kInputIdleAfter`, and while a call or a device
pairing runs. Otherwise it is **idle**. A window coming to the front is not
input: activity starts with the first key, click or touch.

### Active: a page and what it embeds

While active the client behaves as a browser on one host does. A **burst** is a
page and its resources:

- The page: `GET` of the secret URL on a new keep-alive connection.
- Then the resources it embeds, their number from a Pareto distribution
  (`kEmbeddedAlpha` from `kEmbeddedMin`, at most `kEmbeddedMax`), each a `GET` of
  the secret URL with the query `fast=true`, each asked a gap after the one
  before, the gap log-normal (median `kInBurstGapMedian`, sigma
  `kInBurstGapSigma`, at most `kInBurstGapMax`). A resource goes on an idle
  connection of the burst when there is one, and on a new one while fewer than
  `kMaxConnectionsPerHost` are open; every connection of a burst closes when it
  ends.
- A page is asked as Chrome asks for a page it navigates to, a resource as
  Chrome asks for an image on that page: their headers, in their order.
- Every request is `kDecoyRequestMinBytes` to `kDecoyRequestMaxBytes` long,
  log-normal around `kDecoyRequestMedianBytes`, the filler in a cookie; a request
  is never shorter than its headers without the filler. A decoy carries no
  credential of any kind and says nothing about who sent it.

Between bursts comes a **read pause** from a Pareto distribution (`kReadAlpha`
from `kReadMin`, at most `kReadMax`). Real traffic during a read pause takes the
place of the next burst: no decoy is added on top of it, and the next read pause
starts once the real traffic has been quiet for `kInBurstGapMax`. During a call
or a device pairing there are no decoys at all. At the start of a burst the
client replaces its control socket, unless something waits on it.

Going idle sends nothing: the read pause already drawn runs out and no burst
follows it, so the end of activity looks like any other pause.

### Decoy answers

The gateway answers a decoy with random bytes. The query chooses the kind: with
`fast=true` a resource, otherwise a page. **The client does not say how much
comes back**: the gateway draws the length from a log-normal mixture of its own
(`decoy.page`, `decoy.resource` in its config; README), by default a page of
median 30 KiB and sigma 1.0 and a resource of median 15 KiB and sigma 1.5, both
at most 1 MiB. A page is sent as `text/html`, a resource as `image/jpeg`. It is
the gateway that has to resemble a host, so it is the gateway that chooses, and
setting the mixtures to resemble what the front serves makes the two populations
of traffic to one host look like one population.

A decoy off the secret URL is a 404 like everything else, so the gateway is a
source of random bytes only for whoever already holds its path.

### Idle: one quiet socket

While idle the client keeps one WebSocket and does nothing to it: no decoys, no
replacement of the socket, a probe only after a drawn wait of silence, and
`endpoint-status` only when `ready` changes. A dead socket is found when the
device moves to another network - the platform says so: Android's network
callback, Qt's `QNetworkInformation` on a desktop, a change of reachability or of
the transport medium - and otherwise by the keepalive. The client then closes its
sockets and opens them again at once, and the session carries every stream over. The held-open request
that waits for mail is an I2P stream on the gateway; it stays held while the
client has no socket at all, and what arrives meanwhile waits in the stream's
window until the next attach.

What a replacement must not cost is a byte. A stream riding the control socket
is put back by the resume exchange: the gateway names what it received, the
client names what it received, and each resends what the other has not
confirmed. Data frames written into the gap are **not** queued for the next
socket - their bytes are still held against their window, and the replay puts
them back in order. Queueing them as well would send them twice, once behind the
replay.

During a call none of this hides much, because a flow socket is up for the
length of the call and fifty small packets a second is a call. Cover is for the
hours a client is idle, which is almost all of them.

## Framing

One WebSocket message carries exactly one frame.

```
+--------+----------+------------------+
| type   | ref      | body             |
| u8     | u32 BE   | type specific    |
+--------+----------+------------------+
```

The body of a control frame is JSON (the library is already a dependency of
`common`). The body of a data frame is the bytes themselves.

A frame longer than `kMaxFrameBytes` is a protocol violation and closes the
socket. The cap is not only a memory bound: one connection carries a bulk
transfer and a call's media at the same time, and the cap is how long a media
datagram can be made to wait behind somebody else's file.

A JSON body longer than the cap goes as `part` frames under its `ref`, each
carrying the next bytes of the body, and then its own frame with the rest. The
receiving side joins them by `ref` on the socket they came on, and drops them with
that socket. Parts held at once are capped at `kMaxJoinedBytes`; more is a protocol
violation, and so are parts whose last frame does not carry JSON.

### Identifiers

There is **one identifier space** for the whole session, shared by requests,
endpoints and streams. The client allocates even values, the gateway allocates
odd ones (which it does only for an inbound stream). An identifier is never
reused, and it survives a reconnect along with the session, so a frame that
arrives after its subject is gone is recognisably stale rather than ambiguously
fresh. When the counter would wrap, the side that exhausted it ends the session.

`ref` is therefore globally unique, and every response echoes the `ref` of what
it answers. A response is `ok`, `error`, `ready` or `stream-opened`. Any other
frame under the same `ref` is news about its subject, not the answer. An
endpoint's identifier is the `ref` of its `endpoint-create`.

### Frame types

| Type | Name | From | `ref` | Body |
|---|---|---|---|---|
| 0x01 | `hello` | client | request | `{"version": 1}` |
| 0x02 | `ready` | gateway | echo | the session, below |
| 0x03 | `ok` | gateway | echo | `{}`, or the operation's answer |
| 0x04 | `error` | gateway | echo | `{"code": "...", "message": "..."}` |
| 0x05 | `resume` | client | echo | `{"streams": [{"id": n, "received": n}]}` |
| 0x06 | `attach` | client | flow | `{}`, on a flow socket's first frame |
| 0x07 | `tickets` | gateway | 0 | `{"tickets": ["<base64>", ...]}`, the session's tickets topped up |
| 0x08 | `part` | both | of its document | the next bytes of a JSON body over the cap |
| 0x10 | `endpoint-create` | client | endpoint | `{"kind": "stream\|raw", "published": true, "realtime": false, "target": "<host>", "keys": "<i2p base64>", "readers": ["<i2p base64>"], "readerKey": "<i2p base64>"}`, `target`, `keys` with `readers`, and `readerKey` optional |
| 0x11 | `endpoint-stop` | client | endpoint | `{}` |
| 0x12 | `endpoint-status` | gateway | endpoint | `{"ready": true, "host": "<b33>.b32.i2p", "tunnelsIn": 3, "tunnelsOut": 3, "leaseSets": 2, "localRoute": false}` |
| 0x13 | `endpoint-lost` | gateway | endpoint | `{}`: the gateway stopped it |
| 0x14 | `endpoint-renew` | gateway | endpoint | `{"expires": n}`: a presence delegation ends at n, send the next one |
| 0x15 | `endpoint-delegate` | client | endpoint | `{"keys": "<i2p base64>"}`: the next delegation of a presence address |
| 0x16 | `lease-set-refresh` | client | request | `{"endpoint": n, "host": "..."}`: look the host's lease set up again from that destination, answered `ok` with `{"before": {...}, "after": {...}}` |
| 0x20 | `stream-open` | client | stream | `{"endpoint": n, "host": "...", "deadline": 60}` |
| 0x21 | `stream-opened` | gateway | stream | `{}` |
| 0x22 | `stream-inbound` | gateway | stream | `{"endpoint": n, "peer": "<base64>"}` |
| 0x23 | `stream-data` | both | stream | the bytes |
| 0x24 | `stream-credit` | both | stream | u64 BE, the total consumed so far |
| 0x25 | `stream-close` | both | stream | empty |
| 0x26 | `stream-reset` | both | stream | `{"code": "..."}`, and from the gateway `"message"` with the cause |
| 0x27 | `stream-answered` | gateway | stream | empty: the far end of a dialled stream has answered |
| 0x30 | `raw-send` | client | endpoint | u16 BE host length, host, payload |
| 0x31 | `raw-recv` | gateway | endpoint | payload |
| 0x40 | `torrents-open` | client | host | `{"keys": "<i2p base64>", "trackers": ["<url>"]}`, answered `ok` with `{"host": "<b32>.b32.i2p", "keys": "<i2p base64>"}`; `keys` optional: without them the gateway picks the destination, one opened ahead when the trackers are the public ones, and the answer carries its keys |
| 0x41 | `torrents-stop` | client | request | `{"host": n}` |
| 0x42 | `torrent-add` | client | request | `{"host": n, "infohash": "<hex>", "torrent": "<base64>", "name": "...", "peers": ["<b32>"], "sequential": false, "whole": true, "have": "<base64>"}`, `torrent` absent for a torrent named by its hash, `have` optional |
| 0x43 | `torrent-connect` | client | request | `{"host": n, "infohash": "<hex>", "peers": ["<b32>"]}` |
| 0x46 | `torrent-remove` | client | request | `{"host": n, "infohash": "<hex>"}` |
| 0x47 | `torrent-states` | gateway | host | `{"ready": true, "torrents": [...]}`, below |
| 0x48 | `storage-read` | gateway | request | `{"host": n, "infohash": "<hex>", "offset": n, "length": n}` |
| 0x49 | `storage-data` | client | echo | the bytes |
| 0x4A | `storage-write` | gateway | request | u32 BE host, 20 bytes info hash, u64 BE offset, the bytes |
| 0x4B | `storage-done` | client | echo | `{}`, or `{"fault": "missing\|unwritable"}` |

An unknown type closes the socket: a gateway that ignores what it does not
understand is a gateway that silently does half of what was asked.

## Opening and rejoining

The client sends `hello` as its first frame. The gateway answers `ready`:

```json
{
  "version": 1,
  "i2pd": "3.0.0",
  "capabilities": { "routerCounters": false, "destinationCounters": true,
                    "netDbSample": false, "proxy": false, "offlineKeys": false,
                    "warmPool": true, "torrents": true },
  "resumed": true,
  "endpoints": [ { "id": 2, "kind": "stream", "ready": true,
                   "host": "<b33>.b32.i2p", "tunnelsIn": 3, "tunnelsOut": 3,
                   "leaseSets": 2, "localRoute": false } ],
  "streams":   [ { "id": 4, "endpoint": 2, "received": 81920, "finished": false } ],
  "torrentHosts": [ 6 ]
}
```

On a fresh session `resumed` is false and the lists are empty. A version the
gateway does not speak gets `error` with code `version` and a close; there is no
negotiation, because there is one version. A socket that closes before `ready`
ends the client's hello at that moment, and the client opens another.

`endpoints` and `streams` are what is still standing, and that is the whole
statement: a destination or a stream the list does not name is gone, whether the
session was rejoined without it or is a new session that never held it. The
client resets those locally on every attach. Each stream
reports how many payload bytes the **gateway** has received on it. The client
answers `resume` with the same count for its own direction, and then both sides:

- drop from their retained buffer everything the peer has confirmed,
- resend what is beyond it, in order, before any new data on that stream,
  which is why the gateway sends nothing on a stream riding the control socket
  from `ready` until the client's `resume`, or its first other frame, which
  means no `resume` is coming,
- recompute the credit window from the confirmed count,
- say again, for every live stream, how much they have consumed of it.

Nothing more is needed to make a reconnect lossless, and nothing less is enough:
a socket dies with bytes in flight, and a stream that quietly loses those bytes
is a corrupted file or a truncated response. The retained buffer costs no extra
memory, because the credit window already bounds what may be in flight to
`kStreamWindowBytes` per stream per direction.

`finished` is the other half of it, and a byte count alone does not carry it: a
`stream-close` lost with the socket would leave a sender waiting for bytes that
are never coming and a reader waiting for an end that already happened. Each
side reports whether it has finished sending, along with how much it has
received.

Datagrams are not replayed. They are best effort by construction, and what was
in flight when the socket died is simply lost. Nothing is held for an endpoint
whose lane is away either: a datagram that arrives while there is nowhere to put
it is dropped, because audio kept back and delivered late has been played past
already. `kDatagramQueue` bounds what the receiving client holds for a reader
that has not come for it yet, oldest dropped.

### Counts

Each side reports one cumulative number per stream per direction, and that is
the whole of the durability mechanism:

- Under a flow is one TCP socket, which does not reorder and does not lose in
  the middle. The only way a stream loses anything is a **truncation** when the
  socket dies, and a truncation is exactly what one cumulative number repairs.
- The number is already on the wire. `stream-credit` says how many bytes have
  left the receiver's hands, which is the same count the resume exchange asks
  for, so flow control and durability are one mechanism.
- It is idempotent and stateless. Reattaching twice, or reattaching after having
  already resent, converges on the same place.
- Steady state costs nothing: no acknowledgement frames, no timers.

What a byte count does not cover is anything that is not a byte stream, and with
a control socket that is replaced at a burst or after a move to another network
there are two such things.

**Requests the client sent and never saw answered.** The client re-sends them on
the next control socket with **the same `ref`**. Identifiers are never reused
inside a session, so a `ref` is an idempotency key that costs nothing to have:
the gateway keeps what it answered for the session's life, and a repeat gets the
recorded answer rather than a second endpoint.

A dial is the case where there is no answer to record yet: it may hold a minute
of deadline, and a socket can die under it. A repeat that names a dial still
running is not answered twice and does not start a second one - it is dropped,
and the dial that is already running answers once, on whatever socket the
session has by then. Two dials behind one identifier would be two streams
wearing it, which is two sets of bytes arriving as one.

**Everything the gateway pushes** needs no replay at all, because `ready`
carries the whole picture: the endpoints that exist and the streams that exist.
A snapshot on every attach supersedes any sequence of pushes that
might have been missed, which is why `endpoint-status` and `stream-inbound` need
no numbering of their own. This is the reason the resume state is a list.

## Destinations

**The gateway mints the keys.** `endpoint-create` carries no key material,
except for presence (Presence, below): it says what the destination is for and
how it should be built, and the gateway answers `ok` with the address it
created.

```
client -> endpoint-create  ref=2  {"kind": "raw", "published": true,
                                   "realtime": true}
gateway -> ok              ref=2  {"host": "<b33>.b32.i2p", "kind": "raw"}
```

The address is the routing host, the blinded b33 form this project publishes,
and it is the only form the client asks for.

`kind` is exclusive and there are two:

| `kind` | What it is | Who uses it |
|---|---|---|
| `stream` | TCP-like streams, dialled and accepted | The facade link, a lookup, an outbound lease, both ends of a device pairing |
| `raw` | Raw, non-repliable datagrams, no per-packet sender identity | A call's media, and presence |

On the client's side of the seam this is `EndpointConfig::traffic`, said by
whoever raises the destination. It is not read off `realtime`: that names the
lane a destination belongs on, which is a different question from what rides it.

`endpoint-create` deliberately does **not** carry a label or an owner. Those
name what a destination is for and whose it is; they exist for a status view on
the client's own screen, the gateway has no use for them, and a gateway that is
told which destination carries a call and which carries a pairing learns something
it was not given. `realtime` does travel, because it selects the lane the
gateway pins the destination to, which is the difference between a call that
stutters behind a torrent and one that does not.

### The tunnels are the gateway's

A client on a gateway does not choose how its tunnels are built: how long they
are is the gateway's own setting, `i2p.privacy` in its configuration, one for
everyone it serves (minimal unless set), and a destination keeps three tunnels
each way, the same as a client's own, which is not a setting. `endpoint-create` says what a destination is
for and nothing about its tunnels. The exception is
fixed: a realtime `raw` destination carries a call's media
and is always built with one hop each way, because a voice that waits for three
hops is a voice that arrives late. Presence is `raw` and not realtime, and is
built on the gateway's settings.

### Looking a lease set up again

`lease-set-refresh` drops what the client's destination holds of the host's
lease set and asks the netDb for it again from the gateway's router, in a thread
of its own; the answer comes when the netDb answers. `ok` carries `before` (what
the destination held) and `after` (what came back), each `null` or
`{"published": s, "expires": s}` in Unix seconds as the lease set states them.
A destination the session does not hold is `error` `no-endpoint`; a lookup that
fails is `error` `unreachable`. A client sends it after a delivery that got no
answer and when something arrives from that recipient, to learn whether the
recipient has published a newer lease set (`docs-main/api/Federation.md`).

### Warm pools

Because the tunnels are the same for everyone, a destination built ahead of time
fits whoever asks next. The gateway keeps four pools of them, built at start and
refilled the moment one is taken: one of unpublished `stream` destinations on
its own settings - the shape of the facade link, a lookup and an outbound
lease - one of published, realtime `raw` destinations for call media, one of
published `raw` destinations on its own settings for watching presence, and one
of torrent hosts on the public trackers, taken by a `torrents-open`
without keys.
A watching request is the one that brings a `readerKey`; the destination taken
for it is given that key as it is handed out, which libi2pd takes from a running
destination only with this project's patch (`i2pd-patches/0004`).
A request of each shape is answered with the oldest destination its pool holds,
which has usually long had its tunnels; any other shape is built on demand. A
pooled destination goes to one session, once, and is stopped when that session
is done with it, exactly like one built for the request: it was minted by the
gateway either way, and nobody knew its address before it was handed out. The
client therefore keeps no warm reserve of its own here (`capabilities.warmPool`).
This gateway keeps four of the first and two of each of the others by default.

The gateway pushes `endpoint-status` whenever readiness, the tunnel counts, the
held LeaseSets or `localRoute` change, and the client answers `ready()` and `waitReady()`
out of what it was last told. The first `endpoint-status` can arrive before the `ok` to
the create. The status goes on the control socket, and the answer on the socket
the request came in on. The client keeps that status and applies it once the
destination is made. `retagEndpoint` is local to the client and sends nothing.

`endpoint-stop` gives up on everything the destination is waiting for and
refuses to start anything new; the gateway resets every stream on it. A stopped
endpoint is finished with, and its identifier is not reused.

### A destination for one host

An unpublished `stream` destination that will only ever dial one host names it
in `target`: the outbound lease to one recipient, a card or alias lookup and
the facade link do. A target this gateway reaches without I2P - a
published destination of one of its sessions, a facade, or a destination
server-core serves - gets no I2P destination at all. The gateway mints the keys,
builds nothing, answers `ok` with the address those keys give, and the first
`endpoint-status` says `ready` and `localRoute`. Any other target, and no target,
is served from the pool.

Such a destination dials its target and nothing else; another host is
`refused`. When the route goes - the published destination stops, server-core
withdraws the address, the server link drops - the gateway stops the destination
and sends `endpoint-lost`, and the client takes a new one, which is then built.
A destination never changes how it is carried while it lives.

`target` tells the gateway nothing a dial would not, since the host is in the
`stream-open` that follows. A published destination waits for callers it cannot
name and is always built, and for `raw` the field means nothing.

### Presence

Presence is the one place a client hands the gateway keys of its own, in two
shapes:

- **The presence address**, a published `raw` destination built from a
  delegation of the account's presence address: `keys` is the I2P base64 of an
  offline transient that ends with a UTC day, with the b33 blinding key of each
  day it covers, and `readers` the I2P base64 of the 32-byte X25519 public key of
  each reader. Its lease set is encrypted, and only a router holding one of
  those readers' secrets can read it (I2P proposal 123, DH client
  authorisation). The answer names the address the delegation gives, which is
  the one in the account's schedule for the day. A master key is refused.
- **A watching address**, a published `raw` destination the gateway mints as
  usual, with `readerKey`: the I2P base64 of the account's 32-byte X25519
  reader secret for the day, which lets it read the day's lease sets that list
  the account.

The gateway refuses with `bad-frame` a request whose `keys` comes without
`readers`, whose `readers` come without `keys`, that names more than
`kMaxLeaseSetReaders` readers, whose reader keys or secret are not 32 bytes, or whose
destination is unpublished. The presence address is never served from a pool,
since a pooled destination does not have the account's keys; a watching address
is, and is given the secret as it is taken (Warm pools). A destination with
readers is met inside the gateway only by a watching address whose secret
belongs to one of those readers (Meeting on the gateway), the check its
encrypted lease set makes in I2P.

A new reader list is a new destination: the client stops the old one and
creates the address again with the new list. A new day is a new destination as well: the
client creates the next day's address and watching address 5 minutes before
00:00 UTC and stops the old ones 5 minutes after.

**Renewal is the gateway's to ask for.** `kDelegationAskLead` before a
delegation ends, the gateway sends `endpoint-renew` with its end in Unix seconds,
and repeats it every `kDelegationAskEvery` while there is no new one. The client
answers `endpoint-delegate` with a delegation that reaches the end of the next
UTC day; the gateway swaps it into the running destination - same address, same
tunnels - and answers `ok`. It refuses with `bad-frame` a delegation of another
address, or one that ends no later than the one it holds. A destination never
outlives its delegation: `kDelegationLapseLead` before the end, with no new one,
the gateway stops it and sends `endpoint-lost`, and the client raises the
address again with a fresh delegation when it next wants it. The client keeps
no clock for renewal.

### What this costs the client's seam

`EndpointConfig::keys` is optional and absent means "the transport mints this".
A client leaves it empty everywhere but the presence address: every other
destination it raises is one-time and none of them looks at the key afterwards.
Under a gateway a key handed to this backend without readers is **refused**:
one that travelled would widen the exception above.

A caller that wants a key of its own - the
account's own destination, which belongs to the user and is never operated here -
mints it with `Keys::generate()`, which needs no router. On this backend
`Endpoint::privateBlob()` and `Endpoint::publicBase64()` throw: a caller that
wants the private key of a destination it does not hold is a caller that is
about to be wrong about something.

## Streams

`stream-open` carries the caller's whole deadline, not a per-attempt timeout,
and no longer than `kMaxDialDeadline`; a longer one is a `bad-frame`. A session
holds at most `kMaxDialsPerSession` dials and `lease-set-refresh` lookups at once,
`kMaxEndpointsPerSession` destinations and `kMaxStreamsPerSession` streams; one more
is `refused`. A stream to a destination of another session on the same gateway
is reset `refused` when that session holds `kMaxStreamsPerSession` streams. The
gateway as a whole holds at most 1024 sockets that have not yet made or joined a
session, 4096 sessions and 16384 destinations: a socket or a hello over that is
closed, a destination over it is `refused`. A socket that has made or joined no
session 20 s after it opened is closed; a ping does not keep it.
A LeaseSet that is not in the netDb yet is the one reason to dial again: the
gateway asks again as soon as a lookup comes back empty, until the deadline. A
router that knows no floodfill has nobody to ask, and the dial ends at once
with that cause.
Any other failure - a refused or broken connection, a pin that does not
match, a server that does not serve the host - ends the dial at once, and the
`stream-reset` names its cause in `message`.

A host the server link covers skips the router: the gateway opens a pinned TLS
socket to the service that serves it - a facade's `directListen`, or
server-core's gateway listener with the host and the dialling destination named
first - and splices the stream into it. A handshake whose key is not the pinned
one fails the dial like any other unreachable destination. Everything above the transport is unchanged, because
the bytes are the same ones the destination would have carried.

The dial ends in `stream-opened`, or in `stream-reset` with `unreachable`,
`timeout` or `refused`.

`stream-opened` says only that the gateway's I2P stream exists: I2P opens a
stream before the far end has said anything. Once the far end answers - its
router acknowledges what was sent, or bytes come back - the gateway sends
`stream-answered` on the stream's socket, once. A stream over a server link or to
another destination of the same gateway is answered as it opens, and the frame
follows `stream-opened` at once. A client tells an attempt the far end never
answered from one that broke after it did by this frame and by bytes received;
data alone would miss a far end that took a whole message and closed before
replying. A dial in flight when the socket drops keeps going: the
deadline belongs to the session, not to the connection, and its answer goes out
on the socket the session has when it is ready rather than the one that asked.

An endpoint created with `published: true` accepts callers. The gateway pushes
`stream-inbound` with an odd identifier of its own as soon as a peer connects,
and the stream is live from that moment; the client's `accept()` hands out what
it has been pushed. The push waits for a control socket if there is none at that
moment - the client replaces its own on purpose, and a caller nobody is told
about is a caller whose far side waits out its deadline for nothing. A client holding more than `kInboundQueue` unaccepted
streams on one endpoint resets the oldest.

### Flow control

Each stream carries a window of `kStreamWindowBytes` in each direction, granted
when it opens. A sender may have at most a window of uncredited bytes in flight,
and retains them until they are credited, which is also what makes a reconnect
lossless. A receiver sends `stream-credit` as bytes leave its hands: for the
gateway, as the I2P stream takes them; for the client, as the application reads
them. Overrunning the window closes the socket.

The gateway hands what a client sends on a stream to a writer of that stream's
own, so a far side that takes its bytes slowly holds back only its own window:
the socket's other frames and the gateway's threads go on. A `stream-close`
from the client ends the stream once the writer has handed over everything
before it; a `stream-reset` ends it at once. A write that fails resets the
stream with `closed`.

A credit is **cumulative** - the total consumed so far, not an increment - which
is what makes it the same number the resume exchange asks for and what makes a
credit lost with a socket cost almost nothing: the next one says the same thing
with more of it. It is eight bytes, because nothing promises a file stays under
four gigabytes.

Almost, because there is a case with no next one. A sender whose window is full
sends nothing; nothing moves at the other end, so nothing credits it again; and
the credit that would have opened the window went with the socket. The transfer
is then finished as far as the wire is concerned while a window of it sits in a
queue. So **both sides say their counts again on a socket that has just been
handed over**: a cumulative credit per live stream, which is idempotent by
construction and costs one frame each.

A `stream-close` and a `stream-reset` ride the stream's own socket with its
data, not the main one. Sent on the main socket they would overtake bytes still
queued on the flow's, and a reader would be told the stream had ended before it
had.

The window is what makes `pendingBytes()` answerable: bytes handed over that
have not left this device yet, which is written minus credited.

`setReadTimeout` sends nothing: it governs how long the client waits on its own
buffer.

`stream-close` means the sender has no more data; the identifier is retired when
both sides have closed. A `readSome` of a stream whose far side closed returns 0.

## Datagrams

Raw datagrams are best effort, exactly as the router treats them. The gateway
drops a payload the router would drop and says nothing, and so is a datagram
for an endpoint whose socket is not attached. The client keeps at most
`kDatagramQueue` received datagrams per endpoint and drops the oldest, as the
embedded path does. A raw datagram carries no sender identity,
so `raw-recv` carries none either.

Media has a socket to itself, so none of what the main socket queues stands
between a 20 ms Opus frame and the wire. What is left is what the lane cannot
fix.

A media packet on this leg travels over TCP, and TCP will retransmit it until it
arrives. The embedded path sends the same packet as a RAW I2P datagram, where a
loss is simply a loss and Opus conceals it in the 20 ms it owns. Here a lost
packet is resent, arrives after the jitter buffer has played past it, is
discarded, and holds up the packets behind it while it is being fetched. The
lane keeps somebody else's file out of that queue; it does not make the queue
unnecessary.

## Torrents

A client that runs its torrents through a gateway keeps their files and runs no
torrent engine. The gateway runs the engine on its router: the peers, the trackers,
the pieces and their hashes. Whatever the engine would read from or write to a
file it asks the client for instead, at the torrent offset. The client does not take the gateway's word that a piece holds: it checks every
piece written to it against the torrent's own hashes, the torrent being named by
an info hash that reached the client signed and sealed. Its readers see only the
prefix it has checked, whatever `prefix` the states claim; a torrent the states
call complete reads as `checking` until every piece holds, and one with a piece
that does not hold reads as `failed` and its files never take their place.

- `torrents-open` starts a torrent host on the destination of the keys it
  carries, and its `ref` is the host's identifier. `ready` lists the hosts a
  rejoined session still runs in `"torrentHosts"`; a client opens the others
  again with the same keys and adds their torrents again. A destination already
  running torrents for this session or for another one with a control socket is
  `refused`; one running for a session without a control socket stops there and
  opens here. Keys that do not sign for their own destination, or a delegation
  its destination did not sign, are `refused` before any of that.
- A session runs at most `kMaxTorrentHostsPerSession` hosts and
  `kMaxTorrentsPerSession` torrents across them; a `torrents-open` names at most
  `kMaxTorrentTrackers` trackers, and a `torrent-add` or `torrent-connect` at most
  `kMaxTorrentPeers` peers. One more is `refused`. A torrent whose pieces are
  longer than 16 MiB is `refused` at `torrent-add`; one named by its hash alone
  is dropped and reported `failed` once its info shows such pieces. At most 16 of a session's
  torrent frames wait for the gateway at once; one more is `refused`.
- `torrent-add` carries `whole: true` when every file of the torrent is already
  with the client. The gateway then seeds it without reading it first. With
  `whole: false` it starts with the pieces its `have` names, a BitTorrent
  bitfield in base64: the client checks the hashes of the pieces it holds before
  adding a torrent it was fetching.
- `torrent-states` tells, for each host, whether its destination is ready, and for
  each torrent its hash, name, length, bytes left, the complete prefix, bytes and
  rates up and down, connections, each connected peer with the pieces it holds
  (`peers`: `{"host", "pieces", "of"}`, `of` 0 before its bitfield), the most
  seeders and leechers any tracker counted (`swarmSeeders`, `swarmLeechers`),
  phase (`info`, `checking`, `downloading`, `seeding`, `stopped` or `failed`) and
  error. A name that is not UTF-8 has U+FFFD for each byte that does not read. The
  gateway looks at each host every `kTorrentStatesPeriod` and sends its states when
  they changed; to an idle client, only when readiness, a phase, an error or the
  bytes left, up or down changed, a torrent came or went, or a `torrent` is due. A
  new control socket gets them all again.
- A torrent's `torrent` comes with its states once, when its info is known, and
  only while the document stays within `kMaxJoinedBytes`; one that does not fit
  waits for a later document. A torrent whose info alone would not fit is told
  `failed` and removed from its host.
- `storage-read` asks for at most `kStorageChunkBytes`; the client answers
  `storage-data` with exactly that many bytes, or `storage-done` with a fault. A
  piece is read as several requests at once. `storage-write` carries at most
  `kStorageChunkBytes`, answered by `storage-done`. A request not answered within
  `kStorageDeadline` fails the piece it was for, and an answer that comes later is
  dropped. `torrents-stop` fails its host's unanswered requests at once.
- A `torrent-add` whose `peers` name a host of this gateway, of any session,
  that seeds the torrent whole is fetched inside the gateway, without the engine
  and without I2P. The gateway sends the torrent's `torrent` with the fetch's
  states first, then reads each piece from the seeding client, checks it against
  its hash and writes it to the fetching client, in order from the first. The
  states of both sides name the other host as a peer and count the bytes. Once
  every piece is in, or once a piece cannot be read, written or fails its hash,
  the engine takes the torrent on with the pieces written so far.
- A fetch the engine runs moves inside the gateway the same way once a peer the
  client named in `torrent-add` or `torrent-connect`, or one the engine is
  connected to, is a host of this gateway that seeds the torrent whole. The gateway
  looks every 5 seconds. A seed whose copy failed is not taken
  again for that torrent.
- The client keeps a file being fetched to a place of its user's as
  `<name>.part` and renames it once the gateway says the torrent is whole; a
  file kept in its encrypted file store it writes in place. An encrypted torrent
  is ciphered and deciphered by the client, at the same offsets, on every read
  and write.

## Meeting on the gateway

A gateway is a server service its users chose to trust with everything, and it sees both
ends of a dial when both ends are its own. When the host named in `stream-open`
or `raw-send` is the routing host of a **published** endpoint this gateway
operates, for any of its sessions, it connects the two directly and nothing
goes out over I2P.

Both kinds are joined this way. A call's datagrams are handed straight across; a
stream becomes a pair of halves inside the gateway, each with the window its own
client granted. Bytes from one side wait in the other's queue until that side's
window has room, and only what has actually left is credited back - crediting a
queue would be telling a sender its bytes had gone when they had only moved.

The point is the call. Between two users of one gateway the media costs nothing
but the gateway's own loop, with no round trip through tunnels and no share of
their loss, and a file between them moves at the speed of the machine.

The rules are narrow:

- **Only published endpoints match.** An unpublished destination is unreachable
  by design and dialling one fails everywhere else; a gateway that made it
  reachable would be a gateway on which the same client code behaves
  differently. For the same reason a presence address, readable only by the
  readers it names, matches only a datagram from a watching address whose
  `readerKey` is the secret of one of them: the one sender that could have
  found it in I2P. Two users of one gateway then see each other's status
  before either address has its tunnels.
- A directly connected stream reaches the other session as any other inbound
  stream, with `peer` set to the caller's public destination, which the gateway
  knows because it minted it.
- The destination says it was routed here, and nothing else changes: both
  ends' `endpoint-status` carry `localRoute: true` from the first stream or
  datagram joined inside the gateway on, as does a destination that dialled a
  `direct` route. It is shown and never acted on. The users of one gateway learn from it that they share
  that gateway; they already share its operator, who sees all of it.
- A published destination is still built and still published. The gateway
  cannot know who will dial an address before the address exists, so the
  shortcut saves the transit, not the setup. An unpublished one named for a
  local `target` is not built at all (A destination for one host).

What this reveals, stated plainly: two peers can tell from the timing that they
are on the same gateway. That is new information about each other, not about the
operator, who already sees both of them and every address either one dials.

The servers refuse this shortcut among themselves:
mail federates over I2P even between two accounts on one host, because a bypass
there would tell a server operator's users which of them share a server, and a
server is not a server service its users picked. A gateway is, and so the users of a
gateway reach the server its operator linked to it without I2P (The server
link). The two decisions look opposite and rest on the same question, which is
whether the server service in the middle was chosen.

## The server link

A gateway and a server-core of one operator are linked by settings the admin
panel writes into both: the gateway's `server` names server-core's
`gatewayListen` and the key it presents, and server-core's `gateways` lists the
keys of the gateways it admits. The panel also writes the gateway's `direct`
routes, one for every facade of the deployment that has a `directListen`.
Nothing passes through the panel after that.

The link is TLS 1.3 with a key on each side: the gateway pins server-core's and
presents the one its operator socket presents, and server-core admits only a key
in `gateways`. Each connection opens with one JSON line and is then one of two
things.

`{"watch": true}` stays open while both sides run. server-core answers at once
with a line naming every destination it serves, and with another after every
change - an address published, withdrawn, swept or replaced:

```
{"dests": ["<b33>.b32.i2p", ...]}
```

Each line is the whole list, so one missed cannot leave the gateway wrong. The
gateway routes exactly what the last line names. When the watch drops it routes
none of them, stops every destination it minted for one of them
(`endpoint-lost`), and connects again after `kDialRetryDelay`.

`{"to": "<b33>.b32.i2p", "from": "<base64>"}` carries one stream. `to` is the
destination dialled and `from` the public destination that dialled it, which the
gateway knows because it minted it. server-core answers `{"ok": true}` and
serves the stream exactly as one accepted on `to` from `from`, so admission and
the daily limit on contact requests see the sender they would see over I2P. A
`to` it does not serve is answered `{"ok": false}`, and the dial fails as
unreachable.

What server-core learns from the link is what its own destinations would have
told it. What the gateway learns is every address server-core serves, which the
operator of both already had. server-core takes `from` on the gateway's word: the gateway could name
another sender than the real one, which moves only the daily limit on contact
requests. Both ends belong to one operator over a pinned link, so the link
carries no proof of it. The two keys of the link are TLS keys, Ed25519, ECDSA or
RSA, so its authentication is classical; what it carries is agreed through
X25519MLKEM768, the default of OpenSSL 3.5 at both ends.

## What the gateway can answer

| Capability | Under a gateway | Why |
|---|---|---|
| `routerCounters` | false | Routers known, floodfills, tunnels, transport peers: they are the gateway's router's, and that router is shared by everyone using it. A client does not show them, so it is not told them |
| `destinationCounters` | true | Tunnels and held LeaseSets per destination, pushed with `endpoint-status`, for the endpoints of this session and no others |
| `netDbSample` | false | A slice of the netDb is what a server packs into a private reseed. A client never asks for one |
| `proxy` | false | The gateway's clearnet side is its operator's configuration, not a client's |
| `offlineKeys` | false | `refreshOfflineSignature` throws. No client destination is offline-keyed: the one that is belongs to the server and is never operated here |
| `leaseSetRefresh` | true | `lease-set-refresh`, above: the lookup runs on the gateway's router, from the client's own destination |
| `torrents` | true | Torrents, above: the engine runs on the gateway, the files stay with the client |

## The status panel

A session's destinations appear in the I2P status panel exactly as they do when
the router is the one in the process: every one-time destination by name, with
its host, its state and its counts. Running on a
gateway changes where the tunnels are, not what the user is shown.

This needs almost nothing from the protocol, because the panel is already fed
from two places and only one of them is the engine. What a client runs is the
client's own bookkeeping - the SAM backend answers `localDestinations()` from a
registry of its own endpoints and zeroes the counts it cannot know - and the
gateway backend keeps the same registry:

| Field | Where it comes from |
|---|---|
| `label`, `owner` | The client's own `EndpointConfig`, never sent to the gateway |
| `host` | The address `endpoint-create` answered with |
| `published` | What the client asked for |
| `closing` | The client stopped it and is waiting for it to go |
| `ready`, `inboundTunnels`, `outboundTunnels`, `remoteLeaseSets`, `localRoute` | The last `endpoint-status`, which is why `destinationCounters` is true here and false under SAM |

So a call's media destination reads "Call media" and a destination still
building its tunnels reads "building" - the same words, from the same place, as
on a desktop running its own engine. A destination with `localRoute` reads
"gateway routing" and nothing else: a link the gateway carried itself used no
tunnel and looked nothing up, and a destination minted for a local target has
neither.

`localDestinations()` returns this session's endpoints and nothing else. A
gateway serves several clients and each one sees its own: the endpoints of
another session are not in this session's registry, and the gateway is never
asked for a list.

After a reconnect the client joins its registry to the `endpoints` list of
`ready` by identifier, and drops every destination that list does not name. The
panel then shows what actually survived.

### The gateway's own state

Under a gateway the panel names the gateway's host, without the path that opens
it, above this session's destinations. The gateway's own state - routers known,
floodfills, tunnels, transport peers, its proxy, its netDb - describes its
machine and everyone else using it, so it is neither sent to a client nor shown
there; the router figures, the proxy row and the netDb count belong to a router
running in the client's process.

## The health report

`GET /healthz` on the operator socket (`opsListen`) answers the health
report and what this gateway is holding: sessions, destinations, streams,
sockets, rejoins and refusals. The socket speaks TLS and admits only the keys
the operator listed in `opsClients`, and the request carries a signature from a
fingerprint in `operators` - the key says the caller may reach the socket, the
signature says who is asking. Every other service keeps the same kind of socket
for the admin panel.

The public address has no health path: `<base path>/healthz` is the same 404 as
any other path there. A `/healthz` on it would tell a scan that this host runs
a gateway, which is the one thing the secret path is for.

## Errors

| Code | Meaning |
|---|---|
| `version` | The protocol version is not spoken here |
| `bad-frame` | Malformed, oversized, or a type that does not exist |
| `unknown-id` | The `ref` names nothing, or names something retired |
| `no-endpoint` | The operation names an endpoint that is not on this session |
| `wrong-lane` | A data frame arrived on a socket its flow is not attached to |
| `unsupported` | The operation has no meaning on this transport |
| `refused` | The gateway's own policy refused it |
| `unreachable` | The destination could not be reached before the deadline |
| `timeout` | The deadline ran out |
| `closed` | The stream or endpoint is gone |
| `internal` | The gateway failed at something it was supposed to be able to do |

An operation the gateway cannot perform is an error. It is never a zero, an
empty list or a quiet success: a transport that hides what it did not do is
worse than one that cannot do it.

An end is the exception: a `stream-close` or
`stream-reset` naming a stream the gateway has already retired says exactly what
the gateway already did. The far side ended and the client is saying so a moment
later, or a dial never landed and the client is closing what was never opened.
Both sides agree, so there is nothing to refuse.

## Constants

| Name | Value | Why this value |
|---|---|---|
| `kSessionTtl` | 300 s | How long a session outlives its socket. Long enough for a lift, a tunnel or a handover; short enough that an abandoned phone costs the gateway five minutes of tunnels |
| `kTicketBytes` | 16 | A ticket that joins a socket to a live session, from the system's random source |
| `kTicketsHeld` | 8 | Tickets a client holds; the gateway tops them up after `ready` and after `attach` |
| `kHandshakePadMin`, `kHandshakePadMax` | 64, 4096 | The random padding each message of the handshake carries, so the three have no fixed lengths |
| `kMaxFrameBytes` | 16384 | A WebSocket message cannot be interleaved with another, so this is the longest anything can be held by one already going out. It matters most on the main socket, where a stream with no socket of its own shares with control |
| `kMaxJoinedBytes` | 4194304 | The parts one side holds before their document's last frame: a torrent's info with tens of thousands of pieces or files |
| `kMaxSocketsPerSession` | 16 | The main one, a call and a device pairing, with room to spare |
| `kStreamWindowBytes` | 262144 | The in-flight allowance per stream per direction. It is also the retained buffer a reconnect replays from, and the most an unaccepted inbound stream can cost the gateway |
| `kDialRetryDelay` | 2 s | How long the gateway waits before it watches the server link again after the watch dropped |
| `kMaxDialDeadline` | 90 s | The longest dial a client makes, a pairing. A dial is a thread at the gateway, so its life is bounded |
| `kMaxDialsPerSession` | 64 | Dials and lease set lookups one session has under way at once: each is a thread at the gateway |
| `kMaxEndpointsPerSession` | 256 | Destinations one session holds: each is tunnels at the gateway |
| `kMaxStreamsPerSession` | 1024 | Streams one session holds, dialled and accepted together |
| `kMaxTorrentHostsPerSession` | 64 | Torrent hosts one session runs: each is a destination with tunnels and a disk thread at the gateway |
| `kMaxTorrentsPerSession` | 256 | Torrents one session runs across its hosts: each keeps its info and pieces in the gateway's memory |
| `kMaxTorrentPeers` | 64 | Peers one `torrent-add` or `torrent-connect` names: each is a connection the gateway tries |
| `kMaxTorrentTrackers` | 32 | Trackers one `torrents-open` names: each is announced to |
| `kTorrentStatesPeriod` | 2 s | How often the gateway looks at each torrent host's states |
| `kStorageDeadline` | 30 s | How long a `storage-read` or `storage-write` waits for the client before the piece it was for fails |
| `kStorageChunkBytes` | 16347 | `kMaxFrameBytes` less the frame header and the host id, info hash and offset a `storage-write` carries: the most one storage frame moves |
| `kInboundQueue` | 8 | Unaccepted inbound streams per endpoint before the client resets the oldest |
| `kDatagramQueue` | 64 | Received datagrams held per endpoint, at either end |
| `kForegroundKeepaliveMin`, `kForegroundKeepaliveMax` | 30 s, 70 s | The range the silence before a probe is drawn in while the app is in front: a silently lost link shows within about a minute and a half |
| `kBackgroundKeepaliveMin`, `kBackgroundKeepaliveMax` | 120 s, 240 s | The range in the background, under the five minutes a mobile carrier's NAT keeps a silent TCP flow |
| `kProbeTimeout` | 15 s | A probe unanswered this long is a dead socket |
| `kSilenceMargin` | 10 s | Room for a probe drawn at `kBackgroundKeepaliveMax` to reach the gateway |
| `kSilenceLimit` | 265 s | `kBackgroundKeepaliveMax` + `kProbeTimeout` + `kSilenceMargin`: the gateway closes a socket it has heard nothing on for this long |
| `kRecordPadFloor`, `kRecordPadCeiling` | 1536, 4096 | The range a padded record's plaintext is drawn in |
| `kRecordPadMedian`, `kRecordPadSigma` | 1800, 0.5 | The log-normal it is drawn from |
| `kBulkPadMedian`, `kBulkPadSigma`, `kBulkPadMax` | 256, 1.0, 4096 | The padding added to a frame longer than the ceiling |
| `kMaxPaddedBytes` | 20483 | Three bytes, `kMaxFrameBytes` and `kBulkPadMax`: the longest plaintext of a record |
| `kMediaRegimeLeast`, `kMediaRegimeMost` | 2 s, 10 s | How long one regime of a media socket's slots lasts: seconds, so the rate drifts over a call |
| `kMediaGapFloorLeast`, `kMediaGapFloorMost` | 2 ms, 10 ms | The range a regime's lowest gap between slots is drawn in |
| `kMediaGapWidthLeast`, `kMediaGapCeiling` | 22 ms, 36 ms | A regime's highest gap lies at least the width above its lowest and at most the ceiling, which bounds a datagram's wait at one end |
| `kMediaFillerShareMost` | 0.8 | The highest share of empty slots a regime fills |
| `kMediaFramesPerRecord` | 2 | Datagrams one slot carries, so a slot can hold the two frames of a 40 ms gap |
| `kMediaPadPerFrame` | 192 | A voice record of n frames is at least n times this: above a 150-byte Opus frame with its host elided |
| `kMediaPadSpanLeast`, `kMediaPadSpanMost` | 16, 64 | The range a regime's span of voice padding is drawn in |
| `kFillerVoiceLike` | 0.5 | The chance a filler takes a voice record's length |
| `kFillerLeast`, `kFillerMost` | 96, 1200 | The range of the other fillers' lengths, log-uniform |
| `kMediaQueueLimit` | 8 | Datagrams a media socket holds for its slots, 160 ms of voice, beyond which the oldest is dropped |
| `kMediaBacklogBytes` | 2432 | Two of the largest fillers and their tags: while more than this waits to leave, an empty slot sends nothing |
| `kInputIdleAfter` | 120 s | Input older than this leaves the client idle |
| `kEmbeddedAlpha`, `kEmbeddedMin`, `kEmbeddedMax` | 2.4, 1, 30 | Resources per page (SURGE, Barford and Crovella 1998) |
| `kInBurstGapMedian`, `kInBurstGapSigma`, `kInBurstGapMax` | 80 ms, 1.0, 2 s | The gap between a burst's requests |
| `kReadAlpha`, `kReadMin`, `kReadMax` | 1.5, 3 s, 600 s | The read pause between bursts (SURGE) |
| `kDecoyRequestMedianBytes`, `kDecoyRequestSigma` | 600, 0.45 | A decoy request's length, between `kDecoyRequestMinBytes` 300 and `kDecoyRequestMaxBytes` 1500 |
| `kMaxConnectionsPerHost` | 6 | Connections one burst holds at once: Chrome's limit per host over HTTP/1.1 |
| `kDelegationAskLead` | 600 s | How long before a presence delegation ends the gateway asks for the next; ten minutes leave room for a client that is between sockets |
| `kDelegationAskEvery` | 60 s | How often the ask is repeated while no new delegation has come |
| `kDelegationLapseLead` | 60 s | How long before its delegation ends a presence address is stopped, as server-core does with its own delegated destinations |
| `kMaxLeaseSetReaders` | 100 | Readers one presence address names: 100 contacts, the oldest dialogs dropped first |
| `kStatusPeriod` | 250 ms | How often a destination's tunnel and LeaseSet counts are looked at, and pushed when they changed. A destination is looked at at once when it is made and whenever the router says its readiness may have changed, so `ready` reaches the client without waiting for the period |

## What this asks of the client

1. `Backend::eGateway` beside `eEmbedded` and `eSam`, and `RouterConfig` carries
   the gateway's secret URL, whether it is `https`, and its fingerprint.
2. Nothing client-side mints a key for a destination but the presence address:
   elsewhere `EndpointConfig::keys` stays empty and the transport mints.
   `privateBlob()` and `publicBase64()` throw, which is where an assumption that
   the address came from a key of the caller's is caught.
3. `EndpointConfig::target`, the one host an unpublished destination will dial,
   travels in `endpoint-create`; `endpoint-lost` makes `lost()` true.
4. `common/src/I2pGateway.cpp`: `RouterBackend`, `EndpointBackend` and
   `StreamBackend` over the session's sockets, built by `makeGatewayRouter`. It
   attaches a socket to every realtime endpoint and every file transfer, reuses
   TLS tickets, and sends control before unattached stream data on the main one.
5. The client asks `capabilities().proxy` before it calls `setSocksProxy` when
   it builds its router.
6. Activity, bursts, a control socket replaced at a burst's start, probes only
   after silence: the client's own business, the gateway only answers. Padding
   and media pacing are done by both ends.
7. The status view distinguishes three backends: under a gateway it names the
   gateway's host and shows this session's destinations, and shows none of the
   gateway's own state (The status panel).
8. One global setting switches the router off. The library stays linked, because
   the account's own destination is still minted on the device.
