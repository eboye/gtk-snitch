# Verified socket-unit blocks

Administrators can block new TCP connections or UDP datagrams to the currently
verified listeners of one systemd socket unit. The guard uses the kernel socket
cookie of each listener. Other listeners can share the same endpoint and stay
reachable.

The host needs cgroup v2, kernel support for cgroup ingress BPF links, Python with
Gio introspection, iproute2, and systemd with the
[live listener snapshot patch](systemd-live-listeners.md). The installer builds
the small BPF link helper using the system C compiler and Linux headers.

## Firewall Rules

After installing the guard, choose **Verified socket unit** as the firewall.
Select the system manager or your current user manager, enter the name of an
active `.socket` unit, and choose a single TCP or UDP port. Activating the rule
requires administrator authorization. The tested manager interface is the
packaged patch for systemd 262.2. Saving verifies that the selected manager
actually provides the interface.

GTKSnitch saves a token for the unit invocation and exact listener cookies.
The system service reports readiness after verifying that token and
attaching the links. Pausing or removing the rule, changing to an unrelated
profile, and resetting Firewall Rules stop the service. Resuming checks the
saved token again. If the unit has restarted, remove the old rule and create
a new one for the new listeners. These blocks end at reboot and are excluded
from backup and selected rule export.

## Temporary administrator command

```sh
sudo packaging/install-listener-guard
sudo gtksnitch-listener-guard example.socket tcp 8443
sudo gtksnitch-listener-guard --user 1000 example.socket udp 8443
```

Use one command per transport. The selected unit must already have live
listeners. The command verifies the systemd invocation and socket cookies,
attaches a cookie-specific BPF link, and checks the identity again. For a user
manager, the private manager query runs as the selected account. The privileged
process independently confirms that every reported socket belongs to that
account and its delegated cgroup before attaching a link.

The block lasts while the command runs. Press **Ctrl+C** or terminate the command
to remove it. A restarted unit opens new listeners with fresh cookies. Run the
command again to block the new invocation. Temporary blocks are independent of
the desktop firewall rules, profiles, and backups.
