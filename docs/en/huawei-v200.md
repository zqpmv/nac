# Trial on Huawei V200

[Rollout](rollout.md) · [Operations](operations.md) · [Русский](../ru/huawei-v200.md)

How to turn access control on for the first time, on one port. The commands were checked against the Huawei documentation for
V200R022C00 (S5731-S, S5731S-S and others). Login and VLAN assignment were tested on a real S5731S, the rest of the table below
was not.

## Before you start

1. Connect a console. Do not run `save` until everything works: a restart brings the previous settings back.
2. Run these commands and keep the output:

   ```
   display authentication mode
   display interface brief
   display ip interface brief
   display vlan
   display current-configuration | include authentication
   ```

3. Check that:

   - The mode is `unified-mode`. If it is `common-mode`, stop: changing the mode restarts the switch at once.
   - The switch address in NAC is the address of its VLANIF interface. The switch asks NAC from this address and accepts
     disconnect requests on it.
   - The NAC server is reachable through an ordinary port. The S5731 series cannot authenticate devices through the MEth 0/0/1
     management port.
   - The test computers have no static MAC entries, because those bypass access control.
   - Dynamic ARP inspection (DAI) is off. The S5731 series does not support it together with access control.

4. Choose a free port. The S5731S-S32ST4X has eight RJ45 ports, the other 24 take SFP modules. Take the port number from
   `display interface brief`.

A port with another switch behind it is not suitable for the trial: that switch has to pass 802.1X packets, and often does not
by default. Connect the computer directly.

## Turn it on

1. In NAC, add the VLANs, the switch with the “Huawei V200” firmware, a computer with a certificate and a policy for it.
2. On the “Switch setup” page, build the commands for one port. Choose a fallback VLAN.
3. Paste everything above the `interface` lines. This does not affect the ports yet.
4. Check the connection and the secret:

   ```
   test-aaa nac-probe test radius-template nac pap
   ```

   The node must answer with a rejection, because it always rejects the name `nac-probe`. A rejection means that the connection
   and the secret are fine. If there is no answer, check the address, the secret and UDP 1812.
5. Paste the commands for the port and connect the computer.

Was the port an access port with a VLAN assigned? The command `undo port default vlan` removes that VLAN. Without it the switch
stops at the question `This command will delete VLANs on this port. Continue?[Y/N]`. On a port of another type the command fails,
which is harmless.

Does the question still appear? Then the port was a trunk. Answer `N` and find out what is connected to it: usually it is another
switch or an access point, and such ports must not have access control.

## What to check

| Action | Expected result |
| --- | --- |
| Computer with a certificate | Access is allowed in the history, `display access-user` shows it and the right VLAN, it has an IP address |
| Device by MAC address | The same, but after about 30 seconds: the switch waits for 802.1X first |
| Unknown device | A denial in the history, no IP address |
| Clear “Access is allowed” | The computer is disconnected within a few seconds |
| “Restart port” under “Online” | The port goes down and up |
| Stop the node: `docker compose stop radius` | A new login lands in the fallback VLAN |
| Start the node: `docker compose start radius` | The device returns to its VLAN within a minute or two |

To test the fallback VLAN with a single computer, make the switch give up on the server sooner. For the trial only:

```
radius-server dead-count 1
radius-server detect-cycle 1
```

Then restore the defaults: `radius-server dead-count 2` and `radius-server detect-cycle 2`. With them and few logins, the move to
the fallback VLAN can take up to five minutes.

## If a device drops off by itself

The switch sends ARP requests to check that a device is still there. Some devices do not answer requests from 0.0.0.0. Set the
address and the MAC of the gateway for each VLAN:

```
access-user arp-detect vlan 10 ip-address 192.168.10.1 mac-address 00e0-fc12-3456
```

Change this line whenever the gateway changes: with a wrong MAC the devices lose the network.

## Roll back

```
interface GigabitEthernet0/0/10
 undo authentication-profile
 undo port hybrid vlan all
 port hybrid untagged vlan 1
 port link-type access
 port default vlan 10
```

Replace 10 with the old VLAN of the port from the settings you saved. The other commands do not affect ports without
`authentication-profile nac`.

## Sources

- [CoA and DM setup, V200R022C00](https://support.huawei.cn/enterprise/en/doc/EDOC1100277032/e93f1c34/configuring-the-radius-coa-or-dm-function)
- [Fallback VLAN when RADIUS is down, V200R022C00](https://support.huawei.cn/enterprise/en/doc/EDOC1100277032/9a29af14/example-for-configuring-8021x-authentication-escape-used-when-both-the-active-and-standby-radius-servers-are-faulty)
- [RADIUS commands, V200R022C00 (Chinese)](https://support.huawei.com/enterprise/zh/doc/EDOC1100276969/36562c7b)
- [Changing the port type, V200R022C00](https://support.huawei.cn/enterprise/en/doc/EDOC1100277028/360ced5b/how-do-i-change-the-link-type-of-an-interface)
- [NAC restrictions, V200R022C00 (Chinese)](https://support.huawei.com/enterprise/zh/doc/EDOC1100277024/2e45b3b2)
