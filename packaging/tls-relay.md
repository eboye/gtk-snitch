# Verified outbound TLS relay

GTKSnitch’s optional host service checks the first cleartext ClientHello on
selected outgoing TCP connections. Each policy entry names one numeric IP
address and TCP port, one source UID, one expected executable, and one exact
hostname. GTKSnitch checks the actual connection before the relay opens its
upstream socket. OpenSnitch can still block the original connection first.
The relay check also applies when an OpenSnitch rule allows the connection
without opening a prompt or contacting the GTKSnitch bridge.

The service runs in the default host routing domain. Configure each IPv4 and
IPv6 address separately and update the policy when a service changes addresses.
A missing, encrypted, or different TLS server name causes the relay to close
the connection. The client remains responsible for checking the certificate.
The policy selects TCP, so the host firewall still governs QUIC and other UDP
traffic separately. The check covers the first ClientHello and leaves later
application requests encrypted. The desktop editor manages its existing backends.

## Install and configure

Use cgroup v2, a mounted BPF filesystem at `/sys/fs/bpf`, a kernel with BPF
LSM and BTF enabled, and nftables with `destroy table` support. The verifier
uses PID descriptors and the BPF task iterator. Building the optional host
service requires a C compiler, Clang with the BPF target, Linux UAPI headers,
pkg-config, and libbpf development files.

```sh
sudo packaging/install-tls-relay
```

Use the UID and GID of a dedicated unprivileged service account for the relay,
and the numeric UID of the application account for each protected endpoint.
Save a root-owned `/etc/gtksnitch/tls-relay.json` in a directory writable only
by root. The example uses a documentation address. Substitute each value for
your setup. The loopback listener port must be available.

```json
{
  "relay_uid": 990,
  "relay_gid": 990,
  "listen_port": 18444,
  "broker_socket": "/run/gtksnitch-tls-relay/broker.sock",
  "routes": [
    {
      "address": "192.0.2.40",
      "port": 443,
      "hostname": "service.example",
      "uid": 1000,
      "executable": "/usr/bin/client"
    }
  ]
}
```

The `executable` field is the path returned by `/proc/PID/exe` for the running
client. Use a root-owned executable in root-controlled directories, or add the
measured `launch` entry described below. OpenSnitch installations that default to blocking need
rules for the client and relay account to connect to the protected numeric
endpoints. The service uses the host’s `/usr/bin/python3` executable for the
relay process. Check its resolved executable path when creating the rule.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gtksnitch-tls-relay.service
```

The service requires `gtksnitch-tls-gate.service`, which installs the transition
block before `network-pre.target`. For hosts that require the block to succeed
before their network manager can start, add this dependency to the relevant
`NetworkManager.service` or `systemd-networkd.service` drop-in and reload systemd.

```ini
[Unit]
Requires=gtksnitch-tls-gate.service
After=gtksnitch-tls-gate.service
```

During startup the block stays in place while the controller loads the kernel
guards and starts the relay and verifier. It switches the firewall rules in a
single transaction after both workers report readiness. The kernel egress
guard keeps protected TCP traffic from reaching the original server directly
if the redirect disappears. A normal stop reinstates the transition block.
Protected connections need to reconnect after a restart. To activate a policy
edit, restart the relay service.

If the policy file is missing or invalid at startup, the gate blocks the
endpoints named in the saved gate record, `/var/lib/gtksnitch-tls-relay/gate.json`,
and the service reports the error. Correct the policy and restart both units.
If the gate record itself is damaged, the gate blocks the endpoints in the
current policy and reports the record's path. Endpoints that only the damaged
record named are not blocked after the computer restarts.

To deliberately release the protected endpoints, remove any network-manager
drop-in added above and reload systemd. Then stop the units and clear their
dedicated firewall table, pinned programs, and policy record.

```sh
sudo systemctl disable --now gtksnitch-tls-relay.service gtksnitch-tls-gate.service
sudo /usr/local/libexec/gtksnitch-tls/gtksnitch-tls clear
```

## Native helper launch proof

A route can also require SHA-256 fs-verity measurements of the helper and
the native executable that created it. Start the privileged observer for the
route’s source UID before launching the application. Use independently trusted
digests and the observer socket configured during setup. The verifier sends
the same held process descriptor to the observer that it uses to check the
live TCP attempt. Missing evidence, changed process state, or loss of the
observer causes the connection to be declined. [Launch observer setup](launch-provenance.md)

Add this object to the protected helper’s entry in `routes`, using 64 hex
characters for each digest.

```json
"launch": {
  "socket": "/run/gtksnitch-launch-provenance/observer.sock",
  "launcher_sha256": "<trusted launcher fs-verity digest>",
  "helper_sha256": "<trusted helper fs-verity digest>"
}
```
