# Security

[Operations](operations.md) · [Русский](../ru/security.md)

## How the system is protected

- **Signing in to the panel.** A password of at least 12 characters (Argon2id) and a one-time code, required for everyone. After five
  errors, sign-in from that address pauses for a minute, and the pause grows to 15 minutes. Simultaneous attempts are counted before
  they are checked, so they cannot get around the pause. A session ends after an hour of inactivity or after 12 hours.
- **Roles.** Owner, administrator, operator, auditor. Every change and every view of a RADIUS secret goes into the audit log, whose
  records cannot be deleted from the panel.
- **Network access.** Certificates (EAP-TLS) or a MAC address only. Password login is off. Everything a policy does not explicitly
  allow is denied.
- **RADIUS.** Requests without Message-Authenticator are dropped (protection against Blast-RADIUS). A switch is identified by the
  address the packet came from, not by what the request claims. Every switch has its own secret.
- **Secrets in the database.** Keys of the certificate authority, switches and one-time codes, and the Gotify token are encrypted with
  AES-256-GCM using `NAC_MASTER_KEY`. Node and session tokens are stored only as hashes.
- **Nodes.** They talk to the server over TLS 1.3 and check the fingerprint of the authority instead of system certificates.
- **Containers.** The server and the node run without root, without extra kernel capabilities and with a read-only file system.
- **Checks.** GitHub looks for known vulnerabilities in dependencies on every change, and once a week in the server and node images too.

## What you need to do

- Keep ordinary users away from the panel and the RADIUS ports with a separate management VLAN.
- Keep `.env` unreadable to others: it holds `NAC_MASTER_KEY` and the database password. Whoever controls Docker on the server
  controls NAC.
- Store backups and `NAC_MASTER_KEY` in different places.
- Install updates with `make update`.

## What the system does not protect against

- **A MAC address is easy to forge.** Whoever learns a printer's address gets its VLAN, so access from that VLAN must be minimal.
- **Traffic is not encrypted after login.** A device plugged in through its own hub between the computer and the port can use the open
  session. MACsec prevents this, and NAC does not have it.
- **The state of a computer is not checked,** neither antivirus nor updates.
- **RADIUS itself is not encrypted,** so names and MAC addresses are visible to anyone listening on the management network.

## If something is stolen

| What | What to do |
| --- | --- |
| An employee's computer | Clear “Access is allowed” on the device page. The session ends at once and the certificate stops working |
| An administrator's phone | Another owner resets their access under “Administrators” |
| The computer with the second node | Delete the node in the panel. It held the secrets of all switches, so set a new secret for every switch and paste the new commands |
| A backup without the key | Names and addresses are exposed, secrets are not. Change administrators' passwords |
| `NAC_MASTER_KEY` together with a backup, or `.env` | Treat everything as exposed: install NAC again with a new key, and issue new certificates and switch secrets |

A stolen node also keeps its `nac-radius` certificate, valid for up to a year. It can be used to impersonate your network to
computers, but not to learn their keys, which are never sent during a certificate login. If this is unacceptable, install NAC again
with a new certificate authority.
