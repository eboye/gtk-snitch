# Live systemd listener identity

The optional [systemd 262.2 patch](systemd-262.2-live-listeners.patch) adds the read-only
`GTKSnitchLiveListeners` property to the private systemd socket-unit interface.
A single reply contains the unit invocation ID and the TCP and UDP endpoints
and kernel cookies read directly from the unit's active descriptors.
The property is available on the authenticated private manager connection.
It sends no descriptors and does not start a unit or change socket flags.

Apply the patch in the source tree for an isolated systemd 262.2 build or an
administrator-managed package. GTKSnitch's install and setup scripts do not
apply the patch.

```sh
patch -p1 < /path/to/GTKSnitch/packaging/systemd-262.2-live-listeners.patch
```

Run system inspection as root from an administrator-installed GTKSnitch
copy. Run user inspection as the desktop account that owns the socket
unit.

```sh
/usr/bin/python -m gtksnitch.listener_identity example.socket tcp 46000
/usr/bin/python -m gtksnitch.listener_identity --user example.socket udp 46000
```

The inspector requires PyGObject, systemd, iproute2, and a host cgroup v2
hierarchy. It checks the private socket peer's PID and UID and compares two
manager readings around a kernel socket inventory. System-mode listeners
must have UID 0 and a root-managed cgroup. User-mode listeners must carry the
inspecting account's UID and belong to its `user@UID.service` subtree. A
user manager is an account-local source of unit names and descriptor
associations. Its output does not authorize changes to system policy.

The JSON describes the current listener instance. It lists each verified
address, socket UID, cgroup, and 64-bit cookie as a hexadecimal string.
After a restart, query again for the new invocation and cookies. The inspector
rejects missing or ambiguous evidence, including a stock manager without
the property and listeners bound to a network interface.
