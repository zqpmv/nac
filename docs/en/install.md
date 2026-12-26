# Installation

[Project overview](../../README.en.md) · [Русский](../ru/install.md)

## What you need

- A computer or virtual machine with Linux, Docker with Compose, and make. Docker Desktop and rootless Docker do not work:
  they replace the switch address, and NAC uses that address to choose the RADIUS secret.
- A static IP address and accurate time (NTP). Certificates, one-time codes and schedules depend on the time.
- For a second RADIUS node, one more computer of the same kind. It keeps network access working when the first one fails.

### Sizing

Measured with `make load` on a virtual machine with 4 cores that ran the server, the node, the database and the load itself:
50,000 devices, 200 switches, 3,000,000 history records.

| What | Result |
| --- | --- |
| Login with a certificate | 3–4 ms of processor time, one core of a node serves about 250 logins per second |
| Login by MAC address | about 0.4 ms of processor time, 2,900 to 5,900 logins per second |
| A change in the panel reaches the node | within 1–3 seconds |
| Panel pages | usually under 0.2 s, the overview and a search through the whole history about 1 s |
| Memory | server 50 MB, node 110 MB, database 1.2 GB |

A switch rechecks every device once an hour, so 50,000 devices make 14 logins per second on average.
There is plenty of processor time to spare. The history is what takes disk space: about 525 bytes per login.

| Devices | One year of history | 90 days of history |
| --- | --- | --- |
| 100 | 0.5 GB | 0.1 GB |
| 1,000 | 4.6 GB | 1.1 GB |
| 10,000 | 46 GB | 11 GB |
| 50,000 | 230 GB | 57 GB |

`NAC_HISTORY_DAYS` sets how long it is kept. Add space for backups, which include the history too.
To test your own hardware, run `make load`. It uses separate temporary data and needs Go.

### Ports to open

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| Switches | Every RADIUS node | UDP 1812, 1813 | Access and accounting |
| Every RADIUS node | Switches | UDP 3799 | Disconnecting devices |
| Administrators | Server | TCP 443 | Panel |
| Second node | Server | TCP 8443 | Settings and history |

Close these ports to everyone else. Docker publishes ports past ufw rules, so restrict access on a firewall in front of
the server or in the `DOCKER-USER` chain.

## Installing the server

```sh
git clone https://github.com/zqpmv/nac.git
cd nac
make up
```

This creates `.env` with random secrets, builds the images, starts the system and prints the setup code.

1. Put the server name, its IP address and the time zone into `.env`, then run `make up` again:

   ```sh
   NAC_HOSTNAMES=nac.example.com,192.0.2.10
   NAC_TIMEZONE=Asia/Jerusalem
   ```

2. Save `NAC_MASTER_KEY` from `.env` in a password manager. Without it the keys of the certificate authority and the
   switches cannot be read, and every certificate has to be issued again.
3. Open `https://nac.example.com`, enter the setup code and create the owner. Connect an authenticator app and save the
   recovery codes.
4. Add a second owner under “Administrators”, so that losing one phone does not lock you out.

## Panel certificate

The built-in authority issues the certificate, so the browser warns about it at first. There are two ways to fix this.

**Trust the built-in authority.** Download the root certificate under “VLANs and rules” and install it on administrators'
computers.

**Use your own certificate.** Put the files into a `certs` folder and create `compose.override.yml` next to `compose.yml`:

```yaml
services:
  nac:
    environment:
      NAC_CERT_FILE: /certs/panel.crt
      NAC_KEY_FILE: /certs/panel.key
    volumes:
      - ./certs:/certs:ro
```

The server runs as user 10001, which must be able to read the key: `sudo chown 10001 certs/panel.key`.
After replacing the files, run `docker compose restart nac`. If `.env` sets `COMPOSE_FILE`, append
`:compose.override.yml` to it.

## Second RADIUS node

1. On the server, add `NAC_NODE_BIND=0.0.0.0` to `.env` and run `make up`.
2. Add a node under “Nodes and backups”. The panel shows the `.env` contents for the second computer once.
3. Copy the project folder there without `.env` and `backups`, create the `.env` you were shown and run
   `docker compose -f compose.node.yml up -d --build --wait`.
4. On the setup page of every switch, enter the address of the second node and paste the new commands.
5. Test the failover: stop the first node with `docker compose stop radius` and connect a device. Then bring it back with
   `docker compose start radius`.

## Large networks

When hundreds of devices come up at once, for example after a power cut, their requests wait in a Linux buffer. The default
size holds about 200 simultaneous requests. The switch repeats the rest after 5 seconds, but it is better to enlarge the
buffer on every node:

```sh
echo 'net.core.rmem_max = 4194304' | sudo tee /etc/sysctl.d/90-nac.conf
sudo sysctl --system
docker compose restart radius
```

Next: [rollout without stopping the network](rollout.md).
