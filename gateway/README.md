# Bazarish - gateway

A host that runs the I2P router for a Bazarish client, so the client does not.
The client switches its own router off and reaches this over one WebSocket per
flow, in a channel sealed to the gateway's own key; nothing above the transport
changes.

The operator sees every destination its clients dial and holds the keys of the
destinations it mints for them. `PROTOCOL.md` is the authority for the wire and
for what that trust covers.

A gateway is an optional part of a server deployment. Nothing in the deployment
depends on it, and it needs nothing from the deployment: it runs from its own
file alone. The admin panel only watches and tunes it, over `opsListen`.

## Building

It builds with the rest of the server components (the repository's own README), or on
its own:

```
cmake -S gateway -B build-gateway
cmake --build build-gateway -j4
ctest --test-dir build-gateway
```

The gateway is also a package of its own, `bazarish-gateway`, as deb, rpm and apk. Its
first install writes `/etc/bazarish/gateway.json` with a fresh path and starts
the daemon; `bazarish-setup gateway-link https://<the front's name>` then adds the
public address and prints the link (the repository's README, Installing).

## Configuring

One file, given with `--config`. `config.example.json` is a starting point.
These keys are all it reads: a key it does not know, at the top or inside a
section, stops it at start with an error that names the key.

| Key | What it sets |
|---|---|
| `listen` | Host and port. The front reaches it here; clients never do |
| `basePath` | The path the gateway answers at: a slash, then lowercase hex digits. Mandatory |
| `publicAddresses` | Where clients reach the gateway, a list of `{"address", "pin"}`. `address` is `http(s)://host[:port]` with no path; the host may be a domain, an IPv4 or an `[IPv6]` address. Each address makes a link of its own. `pin` is SHA-256 XOR SHA3-256 of the public key's DER of the certificate shown there, in hex: it goes into the link, and a client of that link refuses any other certificate. Written by `bazarish-setup`; empty for a front whose key is not known or changes |
| `state` | Where the router keeps its netDb, keys and tunnels and the gateway its own identity and sealing key; a session's torrents keep nothing on disk |
| `reseed` | su3 archives a router with no peers starts from. Empty leaves the engine its built-in hosts |
| `decoy.page`, `decoy.resource` | The length of a decoy answer, for a page and for a resource (asked with `?fast=true`): `maxBytes` and a list of `parts`, each a log-normal of `weight`, `medianBytes` and `sigma`. Every median lies between 1 and `maxBytes`. Unset: a page of median 30 KiB and sigma 1.0, a resource of median 15 KiB and sigma 1.5, both at most 1 MiB |
| `sessionTtlSeconds` | How long a session outlives its last socket |
| `i2p.privacy` | How long the tunnels of every client's destinations are: one setting for everyone, since a client on a gateway sets none. `minimal` unless given. Each destination keeps three tunnels each way, the client's own count, and that is not a setting; call media is always one hop and six tunnels each way, its path picked by measured round trip |
| `pools.stream`, `pools.call`, `pools.watch`, `pools.torrent` | How many destinations are kept built ahead of asking: unpublished stream destinations with the tunnels above, call-media destinations, published datagram destinations for watching presence, and torrent destinations for file transfers. 4, 2, 2 and 2 unless given, at most 16; 0 builds every one on demand |
| `server` | The server-core this gateway is linked to: the `host` and `port` of its `gatewayListen` and the `pin` it presents. Every destination it serves is then reached without I2P. Written by the admin panel; left out, there is no link |
| `direct` | The facades reached without I2P: `dest`, the `host` and `port` of the facade's `directListen`, and the `pin` it presents. Written by the admin panel |
| `opsListen` | A TLS socket for the admin panel, answering only the keys in `opsClients`: health, settings and restart. Left out, there is no such socket, and the file is edited by hand |
| `opsClients` | The keys allowed to open that socket: the panel prints its own. With this list empty the socket stays closed |
| `operators` | Fingerprints allowed to use that socket |
| `admin` | The fingerprint of the account that manages the gateway from the app. Written when an invite is taken; empty until then |
| `webListen` | Host and port of the management page. Left out, there is none |
| `logLevel`, `i2p.logLevel` | The daemon's log level (`error`, `warn`, `info` or `debug`; `info` unless given) and the router's (`none`, `error`, `warn`, `info` or `debug`; `none` unless given) |
| `serverName` | The `Server` header of every answer |
| `notFound` | A file whose contents are that 404. Empty serves nginx's own page |

Make the path from the system's random source, and keep the file to the daemon:

```
echo /$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')    # basePath
chmod 600 /etc/bazarish/gateway.json
```

The gateway makes its identity and sealing key in `state` on its first start, or
`bazarish-setup` does on install, and logs its fingerprint; the link carries that
fingerprint.

## The front

The daemon speaks HTTP on its own socket. TLS, the public address and the cover
site belong to the front it listens behind, and that front can be anything - a
site, a holding page, a `proxy_pass` to somebody else's. TLS is cover only: the channel inside the socket is what
proves the gateway, so a self-signed certificate or plain `http` on an address
serves as well. A client whose link carries a `pin` refuses any other
certificate; without a `pin` it takes any. The certificate's key is ECDSA or RSA: the client's handshake is
Chrome's, which offers no Ed25519. The front speaks HTTP/1.1 on this host, with
HTTP/2 off (in nginx no `http2 on` and no `listen ... http2` on its address): a
client offers `h2` on decoy connections, as Chrome does, and refuses a front that
chooses it.

```nginx
map $http_upgrade $upgrade { default upgrade; "" close; }

server {
    server_name gateway.example;
    access_log off;
    error_log /var/log/nginx/error.log crit;

    location = /<basePath> {
        proxy_pass http://127.0.0.1:8440;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $upgrade;
        proxy_read_timeout 3600s;
    }
    location / { proxy_pass https://cover.example; }
}
```

## Managed from the app

The `bazarish-gateway` package installs nginx and certbot and makes the gateway
an account's server in the Bazarish app. On install it prints a one-time link
and QR code: the account that opens it within 10 minutes (Settings, External
gateway, Add your own server) administers the gateway. One account does;
`bazarish-setup gateway-invite` prints another link while none does, and
`bazarish-setup gateway-admin-reset` forgets the administrator and prints one.

The app reaches the gateway at its management address, a b33 whose keys are
`state/manage.keys`, and signs every call with the account key. The same calls
answer on the page at `webListen` (127.0.0.1 only; reach it over SSH), signed in
with the account key; its QR code hands the management address to another
device of that account, without an invite. While the gateway has no
administrator, the page's first sign-in also takes the token in
`state/manage.token`, and the page answers only for the `webListen` host,
`localhost`, `127.0.0.1` and `[::1]`.

From the app or the page the administrator adds and removes the addresses clients reach the
gateway at, up to 16: a domain, an address in the local network, one in an overlay such as
Yggdrasil. Each has a port, a self-signed or Let's Encrypt certificate or plain HTTP, and what
any other path shows (a placeholder page, another site, or 404). Plain HTTP suits private
networks and overlays, where nothing needs the traffic to look like a web site; the channel
inside is protected either way. An IPv6 address makes nginx listen on `[::]`. Addresses may
share a port when all of them use TLS on it or none does. An address of a web server of your
own is added as it is, and nginx is left alone.

Each address shows whether it leads to this gateway. The gateway dials it as a client does,
certificate pin included, with a one-time token in the request, and the address is good when
the token comes back to the gateway and the answer is its own card. The dial starts on the
gateway's host: it tells a wrong name, port, certificate or proxy, but not a firewall or a
missing port forward in front of the host, and behind a router that does not return a host's
calls to its own outer address a working address shows as silent.

The gateway writes that request to
`state/front.request`; `bazarish-gateway-front.path` runs
`bazarish-setup front-apply` as root, which writes
`/etc/nginx/conf.d/bazarish-gateway.conf` (`/etc/nginx/http.d` on Alpine), gets the
certificate and turns on its renewal, checks the config, starts or reloads
nginx, enables it at boot and puts the addresses into `publicAddresses`. Under SELinux it lets nginx
reach the gateway (`httpd_can_network_connect`) and take the port. A firewall on the host is
left to the operator: the port, and 80 for Let's Encrypt, must be open. The
certificate keeps its key when it is renewed or made again, so the link stays good. A refused request
leaves the site that was there and is answered in `state/front.error`. The gateway's front and
the portal's are applied one after the other, and a front asked for while another is being
applied comes after it. Under
OpenRC the service `bazarish-front` runs `bazarish-setup front-watch` in place of the
path unit.

## Giving someone the address

One Bazarish link carries where the gateway is and which key it holds:

```
https://bazari.sh/#gateway?v=1&url=https://gateway.example<basePath>&fp=<fingerprint>&pin=<pin>
```

`pin` is there when the address has one. For a front of your own, name the certificate it
shows, and keep its key at every renewal (`certbot --reuse-key`):

```
bazarish-setup gateway-link https://gateway.example /etc/letsencrypt/live/gateway.example/fullchain.pem
```

Without it the link works as well, but whoever can answer for that host name in the
middle of the connection then learns the secret path. An address of your own front added in
the panel or the app has no pin.

The client takes it in its settings, or from a message: tapping the link asks
before putting the gateway into the settings, and the client checks it before
keeping it. The app and the admin panel show a link for each address.

## Health

`GET /healthz` on the `opsListen` socket, with a signature from a fingerprint in
`operators`, answers the common health report plus what this gateway holds:
sessions, destinations, streams, sockets, rejoins and refusals. That socket
admits only the keys in `opsClients`, which is how the admin panel reaches it.
The public listener has no health path: `<basePath>/healthz` is the same 404 as
anything else, so a scan learns nothing from it. Without `opsListen` there is no
health report; the log says when the router has its tunnels.

Each client socket the gateway closes for what the client sent - a record that
does not open, an opening that is neither a hello nor a join, a frame that does
not read, a version it does not speak, a second hello, a socket of no session, a
full session - is one `warn` line with the reason. The line names no address, no
path and no key.

## Settings and restart

The same socket, with the same signature, carries `GET`/`PUT /settings` and
`POST /restart`. `/settings` shows and writes into the config file the log level
(`logLevel`: `error`, `warn`, `info` or `debug`, `info` when the file names
none), libi2pd's lines in that log (`i2pLogLevel`, written as `i2p.logLevel`:
`none`, `error`, `warn`, `info` or `debug`, `none` when the file names none),
the tunnels (`i2pPrivacy`), the four pools (`streamPool`, `callPool`,
`watchPool`, `torrentPool`), the `server` link and the `direct` routes; it never shows the
path. The two log levels, the link and the routes apply at once; the tunnels and the
pools at the next start, since the pools are built then. `POST /restart` exits
with code 90, which a unit with `Restart=on-failure` brings back.

`GET /logs?after=N` on the same socket answers the log lines this process wrote
after line N, as server-core's `/v1/messaging/logs` does.
