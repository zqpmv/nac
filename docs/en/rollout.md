# Rollout without stopping the network

[Installation](install.md) · [Operations](operations.md) · [Русский](../ru/rollout.md)

The order is one port first, then observation, and only then denials. Every step has a quick way back.

> The Huawei commands follow the documentation and have not been tested on a real switch yet. This makes step 2 mandatory.
> For V200 firmware there is a [detailed trial guide](huawei-v200.md).

## 1. Prepare the list

1. Under “VLANs and rules”, add the VLANs that already exist in the network.
2. Create groups, for example staff, accounting, printers and cameras.
3. Add devices by hand or import a CSV file. Add Windows and Linux computers with a certificate, and printers, cameras and
   phones by MAC address. A MAC address is easy to forge, so give such devices their own VLAN with minimal access.
4. Create policies that say which group gets which VLAN. The first match from the top applies. If none matches, access is
   denied.

A CSV example:

```csv
method,name,mac,group
certificate,pc-01,,staff
mac,printer-2-floor,00:e0:fc:12:34:56,printers
```

## 2. Test one port

1. Add the switch and choose its firmware. The `display version` command shows it.
2. On the “Switch setup” page, enter one free port. Do not list the uplink or the port you manage the switch through.
3. Keep a console open. Paste the commands in parts and read the answers. Until you enter `save`, a restart brings the
   previous settings back.
4. Connect a test computer to the port. The attempt appears under “Access history” with the reason for the decision.
5. Check that:
   - an allowed device gets the right VLAN and an IP address;
   - an unknown device does not get in;
   - clearing “Access is allowed” ends the session within a few seconds;
   - with the node stopped (`docker compose stop radius`) the port moves to the fallback VLAN, and returns after the start.

To undo the change on a port:

```
interface GE1/0/1
 undo authentication-profile
```

## 3. Turn on observe mode

Under “VLANs and rules”, choose a working VLAN for observe mode. Now nobody is denied. The device gets this VLAN instead, and
the history keeps the reason why it would have been denied.

Observe mode applies to all switches and has a single VLAN. If offices use different working VLANs, roll them out one by one
and cover the devices of each with policies beforehand.

Move ports in groups, one floor or department at a time. Test a phone with a computer behind it separately.

## 4. Go through the denials

Open “Access history” with the observed filter and the “Unknown devices” list on the overview.

| Reason | What to do |
| --- | --- |
| Unknown device | Add it or find out whose it is |
| No matching policy | Check the device group and the policy conditions |
| This device needs a certificate | Install the enrollment package on the computer |
| Certificate used from another network card | Correct the MAC address on the device page |

Wait at least a week, so that rare devices show up: laptops back from holidays, contractors' equipment.

## 5. Turn the rules on

1. Choose what happens to unknown devices: deny them or place them in quarantine.
2. Warn your support team and turn observe mode off. NAC disconnects those whose decision has changed, and the switch checks
   them again at once.
3. If something goes wrong, turn observe mode back on. It takes effect within seconds.

## Computers

Issue an enrollment package on the device page. The archive holds the certificate, scripts for Windows and Linux
(NetworkManager) and instructions. Windows 10 1709, Windows Server 2019 or later is required. The scripts have not been tested
on real computers yet, so start with one. Send the certificate password separately from the archive.

Every new package cancels the previous certificate at once. A certificate is valid for two years, and the overview warns 30 days
before it expires.
