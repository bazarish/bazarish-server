# bazarish-admin-panel

A single web interface to monitor and manage one Bazarish server: its
`server-core`, `server-service`, facades and private gateways.

## Authentication

Access is restricted to the configured Bazarish identities: the operator places
their own fingerprint in the configuration, and signing in consists of signing a challenge with the client.

1. Take the account's fingerprint from the client (its signature window shows it)
   and enter it in the configuration field `admin`.
2. Open `/login`; the page presents a challenge.
3. Sign the challenge in the client, which is where the key is.
4. Submit the resulting blob. The panel verifies the hybrid signature **locally**
   against the configured admin fingerprints and starts a session.

With no `admin` configured the panel is unclaimed: `/setup` presents a challenge
and asks for the token in `manage.token` of the state directory, and the key that
signs it with that token becomes the administrator. Until then every start logs a
warning with that address.

Signing in requires no backend to be running: the panel performs the
verification. The challenge is single-use and names this panel - the words your
client shows you before signing - so a login blob captured anywhere else cannot
be replayed here, and a challenge from anywhere else is visibly not this panel.

By default the panel calls itself "Bazarish admin panel" at the address it
listens on. Front it behind a name
of your own and the address you open does not match what your client shows:
set `consumer` in the config to the words you want compared.

## Talking to services: identity-signed, no shared secrets

The panel has its own Bazarish identity, generated on first start in `<state>`. It
**signs every service call** (health probes and operator actions) with that
identity, exactly like every other request in the system. Each service authorises
the panel by fingerprint: put the panel's fingerprint (printed at panel startup)
in that service's `"operators"` list. There is no shared secret.

The server service also signs its own quota and transient pushes, so server-core's
list carries both the panel and the server service.

The transport underneath is TLS both ways. Every service makes a certificate of
its own on first start and prints the hash of its key; the panel is configured
with that hash per service and accepts no other, and the service's operator
socket accepts only the key the panel presents, which it prints the same way. A
service URL that is not `https://`, or one with no key named, refuses to load.
Who may call what is decided by the signature and the `"operators"` list, not
by the certificates. What the certificates add is that the two
sockets know each other, which is what lets them be on different machines.

## What it shows

A sidebar with two views, drawn by a small script from the panel's own JSON API:

- **Monitoring** - every configured service probed concurrently through its
  signed `GET /healthz` (name, version, uptime, current and peak RAM, latency),
  re-probed every few seconds.
- **Users** - the accounts on the server service: search by fingerprint (the server service
  does the searching), filter by approval state, open an account to read its
  terms, set its storage quota in megabytes, or approve it. An account whose
  quota, card or address takedown the messaging server has not yet received
  is tagged "server not updated".

The settings of the portal and of each gateway have a Public address section: the
domain or IP address, the port and the certificate the service's own host is asked to
put nginx in front of it with, the same request the app makes
(`gateway/README.md`). While the request is being applied the section says so, and a
refusal is shown there. Removing the portal's address takes its site out of nginx, the
address out of the portal's links, sign-in addresses and reseeds, and, when none is left,
stops the portal until an address is set again. The panel's own settings invite another administrator with a
link that works once within 10 minutes.

The settings page of server-core, the server service, each facade and each gateway
opens with a Logs section: the service's log level and, for server-core, a facade
or a gateway, the level of libi2pd's lines in that log (`none`, `error`, `warn`,
`info`, `debug`). Both apply at once. Its `[open]` opens the
service's log in a browser window of its own, one per service: lines coloured by
level, following the end unless paused, at most 2000 kept, with a mark where
lines were skipped or where the service restarted. The window reads a WebSocket
at `/api/logs`, which admits only a signed-in administrator from a page of the
panel's own origin. For each window the panel holds the service's signed log
call open in turn and forwards what it answers; the socket closes when the
session ends, when that administrator is removed or when the service answers
with an error, and the window then offers to reconnect. At most 8 log windows
are open at once.

The sign-in page needs no JavaScript, so a panel whose services are all down can
still be logged into. The panel's web files live where the config's `assets` points (`web/` in this
repository) - edit them to restyle the panel, then restart it.

Every service keeps the operator's endpoints on a socket of its own, the one
its `opsListen` opens, and the panel is configured with that address. Nothing an operator asks for is on a client-facing socket:
on the facade anyone holding its address could reach it, and the same reasoning
holds for the rest. Because
the link is pinned TLS in both directions, those sockets do not have to be on
this host - the services can sit on several machines without a tunnel between
them.

## Configuration

See `config.example.json`: the authorised admin fingerprints (one string or a
list), the listen address, and the `services` it manages - no secrets. Each
service is named by its operator socket and by the `pin` it presents there; an
`http://` URL or a missing pin refuses to load, so a service cannot quietly be
reached unauthenticated. The list holds one `server-core`, the one
`server-service` bound to it, and any number of facades and gateways; every service
has a name of its own, and a configuration with two of a name, a second core or
server service, or a key the panel does not know refuses to load.

Each facade mints its own address and reports it, and the panel writes them into the server descriptor
whenever the panel is claimed, the service list is saved or a facade is given a
new address. A new
address also rewrites any gateway's direct route to the old one.

The gateways are linked to server-core and the facades the same
way: whenever the panel is claimed, or the service list or the settings of
server-core or a facade are saved, the panel writes each gateway's `server` and `direct` and server-core's
`gateways`. The traffic then goes between them directly.

The panel makes its own certificate in `<state>` on first start and prints the
hash of its key next to its fingerprint. Both go out to every service: the
fingerprint into its `"operators"`, the key hash into its `"opsClients"`.

## Build & test

```bash
cmake -S bazarish-server -B build && cmake --build build -j4
ctest --test-dir build
```

Requires CMake >= 3.20, C++20, OpenSSL >= 3.5. Uses the shared `common` library
(the repository's submodule at `./common`).

## Run

```bash
bazarish-admin-panel --config config.json
```

The config is the only thing on the command line: the state directory, the web
files, the listen address and the services all live in it, so there is never a
question of which of two answers won.
