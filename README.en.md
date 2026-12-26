# NAC

[Русский](README.md)

Network access control for companies: who may connect to a switch and which VLAN they get.
Go, FreeRADIUS, PostgreSQL, and an HTMX web panel in English and Russian.

- Login with a certificate (802.1X, EAP-TLS) or by MAC address, groups, policies with schedules, quarantine, temporary access.
- Observe mode for a rollout without stopping the network, and an explanation of every denial.
- A list of devices online and instant disconnects.
- A built-in certificate authority and enrollment packages for Windows and Linux.
- One-time codes (TOTP), four roles, an audit log.
- A second RADIUS node, backups, notifications through Gotify and iGotify, Prometheus and syslog.

**Status: version 1.0 is being prepared.** Tested with a real FreeRADIUS, an 802.1X client and a load of 50,000 devices, but
not on a real switch yet. Try the Huawei commands and the scripts for computers on one test port first.

## Getting started

You need Linux, Docker with Compose, and make.

```sh
git clone https://github.com/zqpmv/nac.git && cd nac
make up      # creates .env with random secrets, builds, starts and prints the setup code
```

Open https://localhost, enter the code and create the first owner. The overview shows the first steps.

> Save `NAC_MASTER_KEY` from `.env` apart from database backups. Without it the keys of the certificate authority and the
> switches cannot be read, and every certificate has to be issued again.

## Documentation

| | |
| --- | --- |
| [Installation](docs/en/install.md) | Sizing, ports, panel certificate, second node |
| [Rollout](docs/en/rollout.md) | From one port to the whole network |
| [Operations and recovery](docs/en/operations.md) | Denials, updates, backups, failures, notifications, monitoring, commands |
| [Security](docs/en/security.md) | What is protected, what is not, and what to do after a theft |

## Make commands

| Command | What it does |
| --- | --- |
| `make up`, `make down`, `make logs` | Start, stop and keep the data, show the logs |
| `make update` | Make a backup and update |
| `make backup`, `make restore FILE=...` | Create a backup, restore the database from one |
| `make test` | Check the code on a temporary database, needs Go |
| `make stand` | Go through the access scenarios without a switch |
| `make load` | Measure the speed of your hardware, needs Go |

## How it works

- The `nac` server keeps the settings in PostgreSQL. The `radius` node picks up changes every 2 seconds and answers switches
  on its own.
- If the server or the database is unavailable, the node works from its stored copy, even after a restart. It collects the access
  history on disk and sends it once the connection is back.
- If the node itself is stopped, the switch gets no answer and uses the fallback VLAN or turns to the second node.
- Policies are checked from top to bottom, and the first match applies. If none matches, access is denied.
- When devices, policies or settings change, the node at once ends the sessions that would now be decided differently
  (RADIUS Disconnect, UDP 3799), and the switch checks access again. This can be turned off in the settings. If the switch does not
  answer, the new decision applies at the next check, within an hour.
- “Online” is built from RADIUS accounting (UDP 1813). A session the switch has not mentioned for 35 minutes is considered over.
- A MAC address is easy to forge. Give such devices their own VLAN with minimal access.

## Roles

| Role | What it can do |
| --- | --- |
| Owner | Everything, including managing administrators |
| Administrator | Policies, switches, settings, devices, the audit log |
| Operator | Devices and groups, issuing certificates |
| Auditor | View only, including the audit log |

A session ends after an hour of inactivity or after 12 hours. After five errors in a row, sign-in from that address pauses for a
minute, and the pause grows to 15 minutes. Every change goes into the audit log.

## Development

| Folder | Contents |
| --- | --- |
| `cmd/nac` | Commands: `nac` without arguments prints the list |
| `internal/access` | The decision: who gets in and into which VLAN |
| `internal/node` | The RADIUS node: runs FreeRADIUS, keeps a copy of the settings, collects events |
| `internal/background` | Notifications, syslog, history cleanup |
| `internal/dynauth` | Requests to a switch: end a session, restart a port |
| `internal/nodeapi` | The link between a node and the server |
| `internal/pki` | The certificate authority |
| `internal/store` | Data access |
| `internal/secretbox` | Encryption of secrets in the database |
| `internal/config` | Settings from environment variables |
| `internal/db` | Database connection and migrations |
| `internal/web` | The panel: pages, HTMX, the enrollment package |
| `internal/auth` | Passwords, TOTP and recovery codes |
| `internal/i18n` | Texts in both languages |
| `test` | End-to-end and load tests |

Migrations are in `internal/db/migrations`, numbered without gaps. The server applies them at startup.
Never change a released migration, add the next one.

Add every new interface text to both `ru.json` and `en.json`: the server does not start without a translation.

## Server settings

Variables of the `nac` server. With Docker Compose, most of them are set in `.env`.

| Variable | Value |
| --- | --- |
| `NAC_DATABASE_URL` | PostgreSQL address. `NAC_DATABASE_URL_FILE`, a path to a file with the address, can be set instead |
| `NAC_MASTER_KEY` | Encryption key for secrets, 64 hexadecimal characters. Can be a file: `NAC_MASTER_KEY_FILE` |
| `NAC_LISTEN_ADDR` | Panel address, HTTPS, `:8080` by default |
| `NAC_HOSTNAMES` | Comma-separated names and IP addresses of the panel for its certificate, `localhost` by default |
| `NAC_CERT_FILE`, `NAC_KEY_FILE` | Your own panel certificate and key in PEM. Restart the server after replacing the files |
| `NAC_NODE_LISTEN_ADDR` | Address for RADIUS nodes, `:8443` by default |
| `NAC_TIMEZONE` | Time zone for schedules and for times in the panel, `UTC` by default |
| `NAC_HISTORY_DAYS` | How many days to keep the history of logins and sessions, 365 by default, `0` forever. The audit log is never deleted |
| `NAC_METRICS_TOKEN` | Token for `/metrics`, empty: off |
| `NAC_SYSLOG_URL` | Where to send the logs, empty: nowhere |
| `NAC_LOCAL_NODE_TOKEN_FILE` | File where the server puts the token of the neighbouring `local` node |

A node needs `NAC_SERVER_URL`, for example `https://nac.example.com:8443`, and `NAC_NODE_TOKEN` or `NAC_NODE_TOKEN_FILE`.
Its copy of the settings contains switch secrets, so keep others out of `/var/lib/nac-node`.
