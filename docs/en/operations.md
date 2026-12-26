# Operations and recovery

[Rollout](rollout.md) · [Security](security.md) · [Русский](../ru/operations.md)

## A device is not let in

Find it with the search box at the top: by name, by MAC address in any format or by IP. The panel shows the last attempt, the
reason and what to do.

If there are no attempts at all, the request did not reach NAC or was dropped:

| Sign | Cause |
| --- | --- |
| `docker compose logs radius` shows `unknown client` | The switch address is not in the list. The request may come from another interface; on Huawei, the `source` parameter of `radius-server authentication` sets the address |
| The node log has an error about Message-Authenticator | The RADIUS secret differs, or the firmware does not send this attribute. The latter is set on the switch page |
| The log has nothing | Check UDP 1812 between the switch and the node |
| Access is allowed, but there is no network | Check the VLAN on the port and the uplink, and how IP addresses are assigned |

## Routine

| When | What |
| --- | --- |
| Every day | Overview: unknown devices, nodes online |
| Every week | Certificates that expire soon. The latest backup under “Nodes and backups” |
| Every month | `make update` |
| Twice a year | A trial restore on another computer |

Turn on [notifications](#notifications) to hear about problems at once.

## Updating

```sh
git pull
make update
```

This makes a backup, downloads fresh base images and starts the new version. The database is upgraded at startup.
With millions of history records this can take a few minutes. RADIUS nodes keep letting devices in from their stored settings
meanwhile. Update the second node separately, on its own computer:

```sh
git pull
docker compose -f compose.node.yml build --pull --no-cache
docker compose -f compose.node.yml up -d --wait
```

**Going back to the previous version.** An older program does not work with a newer database, so restore the backup together with the program:

```sh
git checkout <previous version>
docker compose build
make restore FILE=backups/nac-....dump   # the backup made before the update
```

## Backups

The `backup` container saves the database to the `backups` folder once a day and keeps copies for 14 days.
`NAC_BACKUP_KEEP_DAYS` sets the period and `NAC_BACKUP_DIR` the folder. To make a backup now, run `make backup`.

Move the copies to another computer. Keep `NAC_MASTER_KEY` apart from them: a copy is useless without it, and together they
reveal every key.

```sh
make restore FILE=backups/nac-20260101-000000.dump
```

The current database is saved once more before the restore. If the restore fails, the previous database stays.
Administrators have to sign in again.

## When something breaks

| What happened | What still works | What to do |
| --- | --- | --- |
| The server or the database stopped | Nodes let devices in from their stored settings, even after a restart. Changes and the panel are unavailable | `docker compose ps`, `docker compose logs nac postgres` |
| One of two nodes stopped | Switches turn to the second one | Bring the node back |
| All nodes stopped | Connected devices stay online, new ones go to the fallback VLAN if the switch has one | Bring any node back |
| The server computer broke | The second node keeps working | Recovery on a new computer, below |
| Nobody can sign in to the panel | Everything | `docker compose exec nac nac admin-reset <login>` |

A node stores up to 100,000 events while the server is unavailable. That is about four days for 1,000 devices and about two
hours for 50,000. After that new history records are lost, but network access keeps working.

### Recovery on a new computer

1. Install Docker and copy the project of the same version.
2. Create `.env` with the previous `NAC_MASTER_KEY`, `NAC_HOSTNAMES` and `NAC_TIMEZONE`.
3. Run `make up`, then `make restore FILE=...`.
4. If the server address has changed, correct it on the switches and in `NAC_SERVER_URL` in the `.env` of the second node.
   Keeping the old address is simpler.

## Notifications

Open “Notifications”. NAC sends them to your [Gotify](https://gotify.net) server: enter its address and an application token.
On Android they arrive in the Gotify app, on iPhone in iGotify. The texts contain no names, MAC or IP addresses.
While Gotify is unavailable, notifications wait for up to a day.

If you have no Gotify, you can run it alongside. Add to `.env`:

```sh
COMPOSE_FILE=compose.yml:compose.gotify.yml
GOTIFY_DEFAULTUSER_PASS=...                     # password of the admin user
GOTIFY_PUBLIC_URL=https://gotify.example.com    # the address entered in the app
```

After `make up`, Gotify listens on port 8680 and the iGotify assistant on port 8681, both on the server only. The phone needs to
reach both over HTTPS, so put a reverse proxy with a certificate in front of them. In the NAC settings, enter `http://gotify`.
On the iPhone, choose External Instance in iGotify and enter both addresses. Messages to an iPhone go through SecNtfy and Apple.

## Monitoring

- **Prometheus:** set `NAC_METRICS_TOKEN` and read `https://server/metrics` with the header `Authorization: Bearer <token>`.
  Useful rules: `nac_node_up == 0` and `time() - nac_last_backup_timestamp_seconds > 172800`.
- **Syslog:** `NAC_SYSLOG_URL=tls://siem.example.com:6514`, also `tcp://` and `udp://`. Network logins and the audit log are sent
  as RFC 5424 with a JSON body. Names and addresses are included here. Records may be lost over `udp://`.
- **Container logs:** `make logs`. The last 250 MB of each container are kept.

## Commands

```sh
docker compose exec nac nac setup-code                          # setup code
docker compose exec nac nac admin-reset boss                     # restore access: temporary password, new TOTP
docker compose exec nac nac switch-add office-1 192.168.1.2      # prints the RADIUS secret for the switch
docker compose exec -T nac nac ca-cert > ca.crt                  # root certificate for computers
docker compose exec -T nac nac device-cert pc-01 > pc-01.p12     # certificate; the password is printed separately
docker compose exec nac nac node-add second                      # token for the second node, same as in the panel
```

A new certificate cancels the previous one at once. If the switch firmware does not send Message-Authenticator in MAC requests,
add `no-message-authenticator` to `switch-add`. This weakens the protection, so use it only for such a switch.
