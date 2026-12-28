# Bazarish server

Every server-side component of Bazarish in one build tree. The protocol they
implement is specified in the `docs-main` repository; the desktop client
(`client-qt`), the alias service (`alias-resolver`) and the shared library
(`common-cpp`) live in their own repositories.

| Directory | Binary | Role |
|---|---|---|
| `server-core` | `bazarish-server-core` | message delivery, mailboxes, federation over I2P |
| `server-service` | `bazarish-server-service` | registration, accounts, the browser portal |
| `facade-http` | `bazarish-facade-http` | the client-facing last mile: a sealed tunnel, forwarded blind |
| `admin-panel` | `bazarish-admin-panel` | operator UI, authenticated by identity signature |
| `gateway` | `bazarish-gateway` | optional: runs the I2P router for clients that do not run their own |
| `setup` | `bazarish-setup` | the package's first install: every config, linked by the keys it makes |
| `common` | - | submodule of `common-cpp`: crypto, I2P transport, embedded i2pd |

The gateway is the one optional component: nothing else here depends on it, and
it needs nothing from the rest.

The components stay separate processes and separate deployment units - a facade
compromise still must not reach the server. They reach each other over TLS,
pinned by the key each one prints when it starts, so the services can be spread over
several machines without a tunnel between them. The shared repository gives
them one `common` submodule and one build of the embedded I2P router.

Every component takes exactly one flag: `--config <path>`. Values live in that
file (JSON, comments allowed), so nothing is settable twice, and the admin panel can change a setting without disturbing the rest of
the file. Each component ships a `config.example.json`.

## Building

The packages are built statically against musl, in Alpine, and run on any Linux on
x86_64 or aarch64. A build from source needs only the libraries `CMakeLists.txt` names.

```
git clone --recurse-submodules https://github.com/bazarish/bazarish-server
cmake -S bazarish-server -B build
cmake --build build -j4
ctest --test-dir build
```

The i2pd patch overlay is applied to the submodule working tree at configure
time, so a fresh clone needs no manual patching.

A single component can also be configured on its own (`cmake -S server-core -B
build-core`); it then picks up the same `common` submodule from one directory up.

## Installing

`packaging/static/Containerfile` is the builder: Alpine with every library the services
link, static. Inside it `packaging/static/build.sh <source> <build dir>` builds and tests,
and `packaging/static/pack.sh <source> <build dir> <out dir>` packs the same programs
three ways: deb and rpm with systemd units, apk with OpenRC scripts. Only the init files
differ; the install hooks are one POSIX shell script for all three.

| Package | What it installs |
|---|---|
| `bazarish-setup` | `bazarish-setup`, the user `bazarish`, `/etc/bazarish` and `/var/lib/bazarish` |
| `bazarish-server-core` | message delivery and mailboxes |
| `bazarish-server-service` | accounts, registration and the service portal |
| `bazarish-facade` | the I2P address clients reach the server at |
| `bazarish-admin-panel` | the web panel that runs the services of one server |
| `bazarish-gateway` | the I2P router for clients that run none; it works on its own |

server-core and the server service together are the server: neither starts without
the other, on the same host or on another. Every package but `bazarish-setup` depends on
it.

Every binary here reports the nearest release tag `vX.Y.Z` as `X.Y.Z (<commit>)`, or
`dev (<commit>)` before the first one. A package is version `X.Y.Z` with the commits
since the tag as its release, `X.Y.Z-<commits>`, read the same way by dpkg, rpm and apk;
before the first tag it is `0.0.0-<commits>`.

The first install of a service runs `bazarish-setup init <service>`: it writes the
service's config into `/etc/bazarish`, its keys under `/var/lib/bazarish`, links it with
the services already on this host over loopback, and enables its unit or OpenRC script. A
service starts only once `bazarish-setup ready <service>` says its links are all there, so
a service that waits for another host is enabled and stays down until it is linked. At the
end of an install through `setup.sh` `bazarish-setup waiting` says what each service here
still waits for; `bazarish-setup status` says it at any time.

An upgrade or a reinstall leaves `/etc/bazarish` and `/var/lib/bazarish` exactly as
they were and restarts only the units that are enabled; a unit the operator disabled
stays disabled. `packaging/static/upgrade-test.sh` checks this byte by byte over an
installed server, in a throwaway Debian container. An install after a removal switches the
service on, as a first install does; `packaging/static/enable-test.sh` checks what is on after
each of these, in a Debian container that runs systemd.

Removing a package leaves the nginx site of its front, `bazarish-gateway.conf` or
`bazarish-portal.conf` in `/etc/nginx/conf.d` (`/etc/nginx/http.d` on Alpine), where it is.

### bazarish-setup

| Command | What it does |
|---|---|
| `init <service>` | writes the service's config and keys, once, and links it with the services here |
| `ready <service>` | exits 0 when the service has every link it needs |
| `waiting` | what each service here still waits for, and the commands that give it |
| `status [--json]` | the services here: their sockets, keys and links |
| `token <service>` | one line with what another host needs of this service |
| `join <token>` | links the services here with the one the token names |
| `listen <service> <address>` | moves the sockets other hosts dial onto an address of this host |
| `gateway-link [<public address> [<certificate>]]` | the links clients take for this gateway, one for each public address, after adding the one named; with the front's PEM certificate named, clients of that link refuse any other (`gateway/README.md`) |
| `invite` | the invite this host waits for: the panel's, or the gateway's where there is no panel |
| `panel-invite`, `gateway-invite` | a one-time link that makes the account opening it an administrator |
| `panel-admin-reset`, `gateway-admin-reset` | forgets the administrators and prints an invite for the next one |

`<service>` is `server-core`, `server-service`, `facade`, `admin-panel` or `gateway`.
A command that changes a service restarts it when it is enabled, under systemd or OpenRC.

A token names where a service is reached and the key it presents; a server service's
and a panel's also name their signing key. Pass tokens over a channel you trust: a
forged one points a service at someone else's key. `token` refuses a service that
listens on loopback only: run `listen` first. The sockets `listen` moves are TLS with
the other side's key pinned and every operator call signed; let only the other hosts
of the setup reach them:

| Service | Sockets |
|---|---|
| server-core | `listen`, `opsListen`, `gatewayListen` |
| server-service | `listen`, `opsListen` |
| facade | `opsListen`, `directListen` |
| gateway | `opsListen` |

### The repository

`setup.sh` adds the signed Bazarish repository to apt, dnf, zypper or apk, whichever the
system has, and installs the packages named; later upgrades come with the system's own.
On RHEL and its rebuilds it also adds EPEL, where certbot is. Fetch it and check its
signature as https://bazarish.org/server.html shows, and run it as below.

### Everything on one host

```
curl -fsSL https://bazarish.org/install-full-server.sh | sudo bash
```

The script checks the signature of `setup.sh` against the release key it names and
installs every package. The install links every service with every other and prints an
invite, a one-time link and its QR code: the account that opens it in the Bazarish app
within 10 minutes administers the server, the gateway's public addresses included.
`bazarish-setup invite` prints another while there is no administrator.

### The server: core, service and panel

```
sudo sh setup.sh bazarish-server-core bazarish-server-service bazarish-admin-panel
```

With the server service on another host, install `bazarish-server-core` and
`bazarish-admin-panel` on one and `bazarish-server-service` on the other, then:

```
core host:     bazarish-setup listen server-core <core address>
               bazarish-setup token server-core
               bazarish-setup token admin-panel
service host:  bazarish-setup join <admin-panel token>
               bazarish-setup listen server-service <service address>
               bazarish-setup token server-service
core host:     bazarish-setup join <server-service token>
service host:  bazarish-setup join <server-core token>
```

The server service asks the running core for its card when it starts, so the core
takes the server service's token first.

### A facade on its own host

```
facade host:   sudo sh setup.sh bazarish-facade
server host:   bazarish-setup listen server-core <server address>
               bazarish-setup listen server-service <server address>
               bazarish-setup token server-core
               bazarish-setup token server-service
               bazarish-setup token admin-panel
facade host:   bazarish-setup join <server-core token>
               bazarish-setup join <server-service token>
               bazarish-setup join <admin-panel token>
               bazarish-setup listen facade <facade address>
               bazarish-setup token facade
panel host:    bazarish-setup join <facade token>
```

Saving the panel's settings then writes the facade's address into the server service,
and the address reaches the descriptor users paste.

### A gateway

```
curl -fsSL https://bazarish.org/install-gateway.sh | sudo bash
```

The gateway runs on its own and prints an invite: the account that opens it in the app
administers the gateway and adds its public addresses there. Behind a front of your own,
`bazarish-setup gateway-link https://<the front's name>` adds the address instead and
prints the link its users take (`gateway/README.md`). To run it from a panel,
install `bazarish-admin-panel` beside it, or join a panel on another host:

```
gateway host:  bazarish-setup join <admin-panel token>
               bazarish-setup listen gateway <gateway address>
               bazarish-setup token gateway
panel host:    bazarish-setup join <gateway token>
```

A panel that also runs a server links the gateway with its server-core when its
settings are saved, so the gateway routes that server's users without I2P. Several facades and gateways are
installed and joined the same way, each on its own host.

## Is AI allowed?

Yes, and it is strongly encouraged. Two things are forbidden. Comments in code that explain
the obvious: they are the first thing to fall out of step with the code when it changes.
Naming an AI as an author or co-author of a commit: the project is no place to advertise AI
companies. Pull requests are considered only when agreed on beforehand and with a guarantee
that the result was checked by hand.

## License

GPL-3.0, see `LICENSE`. The `common` submodule is MIT. Every package carries the licence
and the notices of the libraries linked into its programs, `LICENSE` and
`THIRD-PARTY-NOTICES` in `/usr/share/doc/<package>`; the notices are
`packaging/static/THIRD-PARTY-NOTICES` here.
