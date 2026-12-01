# Little Snitch parity backlog

Parity work from the comparison with Little Snitch 6.5 and Little Snitch 7.0 beta 6. See the [UI research](RESEARCH.md) and [Little Snitch 7 beta release notes](https://www.obdev.at/products/littlesnitch7-beta/releasenotes.html).

## Standing UI requirements

Apply this checklist whenever a feature adds or changes an Undo or Redo action.

- Use **Ctrl+Z** for Undo and support both **Ctrl+Shift+Z** and **Ctrl+Y** for Redo where available.
- Show each shortcut as a clickable, keyboard-focusable keycap hint beside its action. Reuse the [shared shortcut controls](gtksnitch/firewall_ui.py) and their themed hover, focus, and pressed styling.
- Route the button, hint, and shortcut through the same action and any confirmation or preview it requires. Keep each hint visible and enabled only as appropriate for its action.
- Scope shortcuts to the active screen, dialog, or menu. Preserve normal text-editing shortcuts in focused fields.
- Verify button clicks, keycap clicks, and each keyboard shortcut. Check that unavailable actions stay inactive and that shortcuts cannot trigger actions behind a dialog or menu.

## Blocklists

- [x] Disable and re-enable individual hostname entries across all subscribed blocklists. Preserve overrides across refreshes.
- [x] Browse and search entries across all installed blocklists in one view, showing overlapping sources.
- [x] Review and approve newly added blocklist entries, filter by review, usage or enabled state, and open matching traffic from an entry.

## Rule editing and auditing

- [x] Add editable notes and modification timestamps to ordinary firewall rules.
- [x] Show match counts for ordinary rules where the backend can report them.
- [x] Add multiple destinations to OpenSnitch rules and inclusive port ranges to OpenSnitch, firewalld, and incoming nftables rules.
- [x] Extend outgoing nftables rules to port ranges and group multiple destinations in outgoing nftables and firewalld rules.

## Traffic history and privacy

- [x] Delete selected recorded connections and recalculate affected history totals.
- [x] Encrypt saved traffic history details and transfer totals with a desktop-keyring key and migrate existing history.
- [x] Add per-account controls for sharing live endpoints with other GTKSnitch users and viewing opted-in accounts.

## Control Center

- [x] Add a five-minute history chart that filters Control Center activity while scrubbing.
- [x] Add widgets for 24-hour traffic totals and encrypted DNS status.
- [x] Add a configurable system-wide shortcut to open Control Center while GTKSnitch runs in the background.
- [x] Add 24-hour Denied and Blocked widgets for recorded OpenSnitch verdicts, with drill-down to the matching Connection Log events.

## Connection alerts and GeoIP

- [x] Add global connection prompt defaults for detail level, rule scope, lifetime, and profile.
- [x] Verify DB-IP GeoIP downloads against the publisher’s HTTPS release checksums, validate embedded metadata, and reject downgrades before replacement.

## Linux enforcement follow-up

- [x] Validate and implement per-app inbound enforcement for listeners owned by a running systemd service cgroup. See the [Linux firewall scope and identity findings](RESEARCH.md#linux-firewall-scope-and-identity).
- [x] Add publisher-based app identity for system-installed Flatpak native executables. Verify the running executable against the signed app ref and an administrator-pinned repository key.
- [x] Extend stable app identity to native executables from signature-validated Arch packages and document why parentage alone cannot authorize helper traffic. See the [identity findings](RESEARCH.md#linux-firewall-scope-and-identity).
- [x] Extend inbound rules to listeners owned by desktop app cgroups and verify wildcard and dual-stack socket matching. See the [Linux firewall scope findings](RESEARCH.md#linux-firewall-scope-and-identity).

## Connection Log

- [x] Add right-click Allow and Block actions for recorded connections.
- [x] Add actions to copy a log entry, process name, or hostname.
- [x] Add shortcuts to filter the connection list to a log entry’s process or hostname.

## Firewall enforcement and app identity

- [x] Support stable, verifiable app identity across updates and moves through an [administrator-approved executable catalogue](docs/user-guide.md#firewall-rules).
- [x] Investigate per-app inbound enforcement. See the [Linux firewall scope and identity findings](RESEARCH.md#linux-firewall-scope-and-identity).
- [x] Add Current user, System accounts, and All users scopes for outgoing nftables rules.
- [x] Add OpenSnitch prompt lifetimes that expire when the requesting process exits or the graphical login ends.

## Rules workspace

- [x] Add subscriptions to full rule groups, with review for new or changed rules.
- [x] Add bulk enable, disable, and profile moves for saved rules.
- [x] Add a process-focused view for executable rules and shared rules that match observed connections.
- [x] Let users group suggestions by process or destination and turn a group into one rule.
- [x] Keep expired temporary rules available for review.

## DNS and connection explanations

- [x] Count confirmed encrypted DNS lookups over 24 hours for the managed DoH and DoQ proxy. Show the count in Control Center and DNS Performance.
- [x] Show per-resolver DNS answer and failure rates and fallback activity for the managed DoH and DoQ proxy. Show operator jurisdiction for built-in providers.

- [x] Add custom encrypted DNS resolvers, including provider-specific HTTPS profile paths.
- [x] Investigate optional enforcement for ordinary port-53 DNS requests sent outside systemd-resolved, including compatibility with VPNs and split DNS. See the [direct DNS enforcement findings](RESEARCH.md#direct-port-53-dns-enforcement).
- [x] Add an opt-in online connection research assistant with a preview of what will be sent.
- [x] Expand support for developer-supplied explanations of connection purpose.

## Desktop and administration

- [x] Add a persistent tray traffic indicator on desktops that support it.
- [x] Let users resize Control Center widgets.
- [x] Add a known-networks view with history, filtering, and editable profile assignments.
- [x] Add administrator controls for rule and settings editing on managed accounts.
- [x] Add a guided uninstall with a choice to keep or remove GTKSnitch data.

## Remaining Little Snitch parity

- [x] Filter connections by clicking map locations, with selection of multiple destinations and a way to clear the location filter.
- [x] Show VPN-routed connections on the map and globe from the device to the VPN exit and onward to the destination. Keep split-tunnel traffic on its per-connection route and flag unknown exits.
- [x] Export recorded traffic for a selected time range as CSV.
- [x] Add a traffic and administration CLI for historical export, live traffic streaming, and authorized rule and profile management.
- [x] Add opt-in enforcement for ordinary DNS sent directly to port 53 by the current account.
- [x] Validate Direct DNS with a live OpenVPN tunnel in isolated network namespaces. Cover split DNS, DNS root routes, resolver changes, disconnects, reconnects, and same-account direct DNS.
- [x] Report Direct DNS compatibility problems when the resolver configuration changes. Verify that disabling the filter restores access to a replacement port-53 resolver in isolation.
- [x] Validate NetworkManager’s OpenVPN plugin in both systemd-resolved and file-managed DNS modes, including reconnects with a changed VPN resolver.
- [x] Validate Direct DNS with NetworkManager’s OpenVPN kernel Data Channel Offload, including a changed VPN resolver, ruleset replacement and reapply, and file-managed DNS.
- [x] Verify split DNS with modern OpenVPN DNS pushes in NetworkManager, including mixed pushes and an explicit VPN profile route.
- [x] Show the DNS servers and domains systemd-resolved reports for each interface, including VPN interfaces without DNS settings.
- [x] Validate standalone WireGuard reconnects with nftables and test resolver changes through openresolv.
- [x] Validate NetworkManager’s dual-stack WireGuard profiles with IPv6 DNS, split and full tunnels, a resolver change on reconnect, filter recovery after a simulated firewall reload, and file-managed DNS.
- [x] Validate systemd-networkd’s dual-stack WireGuard with split and full-tunnel DNS, a changed resolver on reconnect, and networkd-managed nftables masquerading.
- [x] Verify Direct DNS through an actual firewalld nftables reload with a dual-stack WireGuard tunnel active.
- [x] Validate Tailscale reconnects with nftables and MagicDNS through the systemd-resolved stub. Verify the compatibility warning and recovery when Tailscale manages the resolver file.
- [x] Validate Tailscale peer data, DERP relay, and IPv4 exit-node reconnects with Direct DNS enabled in a private tailnet.
- [x] Validate strongSwan IKEv2 reconnects when the VPN supplies a new resolver and manages the resolver file.
- [x] Validate NetworkManager’s strongSwan IKEv2 plugin with split DNS, a changed VPN resolver on reconnect, and NetworkManager’s file-managed DNS mode.
- [x] Verify the Direct DNS warning and recovery when NetworkManager moves a strongSwan VPN from systemd-resolved to dnsmasq.
- [x] Validate standalone OpenConnect against ocserv with systemd-resolved split DNS, a changed resolver on reconnect, and the vpnc-script resolver-file fallback.
- [x] Support the static systemd-resolved stub in Direct DNS and guard against a disabled or single-transport stub. Verify with an isolated VPN reconnect and resolver reload.
- [x] Validate NetworkManager’s OpenConnect plugin with split DNS, a changed resolver on reconnect, a VPN-wide DNS route, and a file-managed resolver.
- [x] Detect resolver-file rewrites that leave systemd-resolved’s stub mode intact. Verify that Direct DNS warns, keeps Disable available, and accepts the restored stub file.
- [x] Verify live systemd-resolved TCP and UDP listeners before enabling Direct DNS. Test port conflicts and recovery with a live WireGuard tunnel.
- [x] Validate NetBird with systemd-resolved split DNS and NetBird-managed resolver files. Check Direct DNS through reconnects with both NetBird firewall backends.
- [x] Validate Mullvad’s desktop daemon with a local WireGuard relay, a resolver change on reconnect, and its direct resolver-file backend.
- [x] Verify missing Direct DNS rules and recovery after a full external nftables ruleset replacement followed by a Mullvad reconnect.
- [x] Validate Direct DNS when an OpenVPN client’s reconnect hook replaces the full nftables ruleset or only the IPv4 iptables compatibility table.
- [x] Validate Eddie’s built-in nftables Network Lock on connect and on a user-requested disconnect and reconnect. Check Direct DNS detection and recovery while the lock is active.
- [x] Detect and remove a Direct DNS table restored from a VPN firewall snapshot after Direct DNS was disabled.
- [x] Distinguish saved Direct DNS settings from live nftables rules with an authorized check that detects missing or altered rules.
- [x] Keep Direct DNS enforcement when another firewall rule rewrites the destination port. Verify and upgrade the older filter without changing the other firewall rules.
- [x] Let the primary and fallback encrypted DNS resolvers use different protocols.
- [x] Add profile-specific encrypted DNS settings and exceptions, including switching to system DNS for a profile.
- [x] Flag shared-IP hostname conflicts and guard hostname-scoped decisions in GTKSnitch prompts.
- [x] Block unanswered hostname-conflict reviews for GTKSnitch-handled Allow rules and link the block reason to the saved rule.
- [x] Keep hostname and domain rules saved from port-53 prompts on the reported DNS transport and port. Show OpenSnitch-reported names separately from verdict evidence.
- [x] Require a one-time decision when a reported port-53 name would trigger a broader hostname or domain Allow rule in the GTKSnitch helper. Link an unanswered block to the saved rule.
- [x] Exclude port 53 from broad hostname and domain Allow rules when GTKSnitch saves them to OpenSnitch. Preserve explicit DNS scopes and verify daemon-side matching with a real lookup.
- [x] Apply the same port-53 exclusion to older rules restored from backups or removal history, selected imports, approved subscription updates, and disabled rules when enabled.
- [x] Respect port-53 exclusions in Rule Insights so redundant-rule cleanup preserves explicit DNS rules and older rules that still cover port 53.
- [x] Withhold a live socket’s reported hostname when matching OpenSnitch reports conflict. Keep port-53 question names out of live resolver attribution.
- [x] Discard live hostname reports that could describe multiple sockets with the same endpoints and process. Accept fresh reports when only one socket matches.
- [x] Replace stale hostname suggestions in Needs Review when the same identified socket loses its reported name. Apply the same check when restoring detailed traffic history or acting from an open inbox.
- [x] Verify when stock OpenSnitch decides on IPv4 and IPv6 TCP connections relative to the TLS handshake. Compare helper decisions with an active daemon rule and check whether an acknowledged hostname rule can match before TLS.
- [x] Test how stock OpenSnitch uses a normal systemd-resolved lookup for an automatic hostname rule. Verify what happens when two valid DNS names share an address.
- [x] Test first-datagram TLS names and cached DNS names in stock OpenSnitch’s IPv4 and IPv6 HTTP/3 decisions. Compare requests sent to GTKSnitch with daemon-only rules.
- [x] Require a one-time decision for helper-managed hostname and domain allowances outside port 53, even when OpenSnitch reports a single name. Link an unanswered review to its saved rule.
- [x] Keep a dismissed hostname review tied to the same verified TCP socket across short retries. Require a fresh decision for new sockets.
- [x] Limit hostname retry-cache socket lookups to the OpenSnitch request time left after reserving time for the reply. Keep timed-out lookups out of the cache.
- [x] Test a second TCP decision stage against the live TLS ClientHello on IPv4 and IPv6. Check shared-IP names, fragmentation, missing names, and encrypted ClientHello before opening an upstream connection.
- [x] Verify that stock OpenSnitch sees the original application and endpoint before a local TLS relay, that its direct blocks prevent relay connections, and that a stopped relay blocks the redirected traffic in the VM.
- [x] Test a local verifier that identifies the live client application from the relay’s accepted socket. Check IPv4 and IPv6, unauthorized callers, and shared client sockets.
- [x] Match the relay’s live client socket to kernel evidence from its original TCP connect attempt. Verify both IP families on Linux and Linux LTS, including missing evidence and a descriptor handoff after the original process exits.
- [x] Record the process leader’s start time and executable file identity at TCP connect time. Verify worker-thread connections and refuse changed process or executable evidence on Linux and Linux LTS.
- [x] Compare the kernel’s process start time and execution counter at connect time and when deciding whether to forward. Check same-file re-exec from the main thread and worker threads, and a failed exec attempt.
- [x] Record a fresh TCP attempt when a socket reconnects. Verify duplicate calls, route failures, and a reconnect after re-exec on IPv4 and IPv6.
- [x] Match each relay socket to its TCP handshake when a reconnect reuses the client socket, both addresses, and both ports. Retain the old relay descriptor to verify that the two attempts cannot be interchanged in the VM test.
- [x] Verify TCP Fast Open across both IP families. Forward approved early TLS data only after the TCP handshake completes. Check cookie fallback, a disallowed name, and a missing final ACK.
- [x] Verify the caller of synchronous TCP writes after the relay has approved the connection. Check descriptor inheritance, same-file re-exec, and grant removal on close on both IP families.
- [x] Establish the synchronous write guard at TCP connect time. Hold a ClientHello for review, verify that another holder cannot queue data, and refuse forwarding when the guard record is missing.
- [x] Check synchronous reads on guarded TCP sockets. Verify descriptor inheritance, same-file re-exec, and unread data after TCP close while the descriptor remains open.
- [x] Apply the TCP socket identity check to `sendfile()` and `splice()`. Verify TLS payloads in both directions and deny the same operations from another descriptor holder.
- [x] Verify relay and verifier process restarts against pinned kernel state. Keep existing streams protected, refuse new streams while the verifier is unavailable, and authenticate the replacement relay before forwarding.
- [x] Verify activation and teardown with an nftables transition block. Keep the block after a failed update, let existing redirected streams finish during teardown, and preserve unrelated traffic.
- [x] Interrupt a relay upgrade before and after the firewall switch and hook installation. Reconcile the pending upgrade record with the actual rules and pinned maps, and verify that replaying completion is safe.
- [x] Verify the relay ordering on a cold systemd boot. Install the transition block before private network setup and require runtime readiness before switching to redirection on IPv4 and IPv6.
- [x] Simulate whole-VM power loss during a relay upgrade, both while the transition block is active and after the replacement redirect commits. Verify that cold boot recovers the pending record and keeps protected IPv4 and IPv6 traffic blocked until the relay and verifier are ready again.
- [x] Verify startup with NetworkManager and systemd-networkd on Linux and Linux LTS. Check that a failed transition block prevents the manager from starting, and that successful IPv4 and IPv6 setup keeps protected traffic blocked until the relay and verifier are ready.
- [x] Reproduce approved TLS drops caused by slow socket lookups. Verify a shared verifier deadline on IPv4 and IPv6 and confirm that late or missing evidence still blocks forwarding.
- [x] Reproduce first-connection TLS drops when a TCP socket lookup waits for cold UDP diagnostics. Query only the relevant transport in GTKSnitch’s socket verifier and verify both IP families.
- [x] Measure exact kernel TCP lookups separately from process ownership and upstream connection setup. Repeat approved, refused, and recovery cases under heavier host CPU contention.
- [x] Test duplicate TCP endpoints across network namespaces and VRFs. Verify namespace-bound relay lookups and interface-specific socket identities on IPv4 and IPv6.
- [x] Carry the verified interface into the TLS relay’s upstream connection. Check explicit and nftables-redirected connections, and refuse forwarding when the interface is unavailable.
- [x] Test simultaneous nftables redirects with identical TCP tuples across VRFs. Verify original-destination lookup and upstream routing with separate connection-tracking zones on IPv4 and IPv6.
- [x] Validate teardown of zoned VRF redirects. Drain approved streams, refuse pending and new connections, retain the gate after failed cleanup, and preserve unrelated conntrack zones.
- [x] Check what happens when an existing nftables rule assigns a different zone to the same packets. Verify which rule wins when hook priority changes.
- [x] Test relay teardown while verified requests and upstream connection attempts are in flight. Refuse new upstream admissions and keep the gate in place until previously admitted attempts settle.
- [x] Verify that an unexpected or missing conntrack zone blocks protected relay traffic before redirection. Check that the other VRF stays reachable and that restoring the intended rules recovers both VRFs.
- [x] Verify that untracked protected traffic and missing redirect rules cannot send a new connection directly to its destination while the relay guards remain active.
- [x] Test an independent kernel egress guard through empty and unrelated replacement nftables rulesets. Verify that protected connections stay blocked and that reinstalling the relay rules restores verified forwarding.
- [x] Narrow the fallback egress guard to the selected TCP port. Verify that another TCP port and same-port UDP at the same destination stay reachable through ruleset replacement. Cover IPv4-mapped IPv6 sockets with both TCP ports.
- [x] Verify the fallback egress guard against destination-port rewrites. Check both IP families, unrelated traffic, and recovery after restoring the relay rules.
- [x] Reproduce a relay upstream connect timeout after successful verification. Test transient and persistent TCP packet loss with two- and four-second connect limits, then verify IPv4 and IPv6 recovery under shared CPU load.
- [x] Run simultaneous approved and refused IPv4 and IPv6 TLS connections through the relay prototype under shared CPU load. Check that the peer receives only approved connections.
- [x] Maintain the first TLS ClientHello reader and upstream admission checks in the repository. Run the relay fixture with the maintained code under CPU contention.
- [x] Maintain original TCP destination recovery, root broker authentication, and bounded two-way forwarding in the repository. Verify the transport with the VM fixture under CPU contention.
- [x] Review and replay the original intermittent TLS failures. Record the reproduced failure modes and the missing timing evidence that prevents identifying the specific cause of the archived drops.
- [x] Verify the packaged TLS relay under host contention, including short and sustained upstream packet loss and recovery on IPv4 and IPv6.
- [x] Verify the hostname on each configured TCP connection before opening the upstream connection, including decisions OpenSnitch makes without contacting GTKSnitch. [Supported host policy](packaging/tls-relay.md)
- [x] Extend incoming app rules to shared ports when verified listeners bind distinct local addresses.
- [x] Extend incoming rules to system socket units with a verified, root-managed listener cgroup at packet time.
- [x] Cross-check system socket unit endpoints with the kernel listener before saving and pin verified specific local addresses.
- [x] Retain verified IPv4 and IPv6 wildcard bindings in new incoming listener rules, including mixed wildcard and specific-address bindings.
- [x] Permit listeners in separate cgroups to share a port when their wildcard bindings cover different IP families.
- [x] Test whether a cgroup eBPF ingress filter can block a single TCP or UDP listener by its kernel socket cookie in a shared cgroup.
- [x] Test whether a systemd probe can identify the exact listeners for a socket unit in the shared manager cgroup. Check descriptor flags and service activation side effects.
- [x] Test systemd socket-unit hooks for listener identity at startup. Verify stale records are rejected and compare socket flags with an unhooked unit.
- [x] Test read-only matching of systemd socket units to live TCP and UDP listener marks across manager reloads and unit restarts.
- [x] Prototype a systemd manager query that reports live listener cookies with the unit invocation ID. Verify IPv4 and IPv6 TCP and UDP ownership across reload and restart.
- [x] Test ingress enforcement end to end using the manager prototype and real socket activation, including rule removal and listener restart on Linux and Linux LTS.
- [x] Verify individual listeners in a shared user-manager cgroup with the systemd prototype on Linux and Linux LTS. Compare the live listener evidence with stock systemd.
- [x] Let incoming rules match a specific local IP and port or port range when a shared listener cgroup cannot identify the app. Keep the source filter and verify TCP and UDP on both IP families.
- [x] Pin verified local addresses when a single cgroup owns the port. Test that later bindings under that same cgroup stay outside the saved TCP and UDP rules.
- [x] Reject source filters outside the verified listener’s IP families and require explicit IPv4 coverage evidence for IPv6 wildcard listeners. Validate TCP and UDP against live sockets.
- [x] Recheck the system socket unit’s invocation and configured bindings around the kernel listener inventory. Reject the save if the two readings disagree.
- [x] Require live listeners for every configured binding on the selected protocol and port. Reject partial TCP and UDP bindings left by a socket-unit reload.
- [x] Reject listener-cgroup rules when a configured or live binding is tied to a network interface that the rule cannot preserve.
- [x] Verify a stock systemd administrator can move a system socket unit out of the shared manager cgroup with `NFTSet=` and save its TCP and UDP rules through the existing verifier.
- [x] Add incoming-interface endpoint rules to distinguish traffic to the same address and port on different links. Show possible matches when packet ingress is unavailable.
- [x] Save the verified invocation for system socket-unit rules. Require it before changing an active rule or activating the saved rule again, and keep removal available after restart.
- [x] Remove GTKSnitch’s nftables table on reset when listener rules are only in expired history. Preserve other tables and keep the records if authorization is cancelled.
- [x] Recheck the configured and live bindings before reactivating or editing a saved listener rule. Refuse binding drift under an unchanged socket-unit invocation.
- [x] Package an opt-in administrator guard for individually verified system and user socket units in shared manager cgroups. Check IPv4, IPv6, TCP, UDP, and removal when the command exits.
- [x] Integrate individually verified shared-cgroup listeners into the desktop firewall rule lifecycle. Verify the required live listener interface before saving. Document support for the patched systemd 262.2 build.
- [x] Allow explicitly registered native helpers from the same signed system Flatpak on opted-in publisher rules.
- [x] Verify registered Arch package helpers through signed executable checks and membership in the same root-managed systemd service.
- [x] Support registered Arch helpers in a dedicated root-managed transient scope with signed executable, live parent, and membership checks.
- [x] Validate pidfd-bound fork and first-exec evidence for non-root helpers across reparenting, subsequent execs, and process exit in an isolated VM.
- [x] Validate exec-time fs-verity measurements for the launcher and helper on Linux and Linux LTS, including pathname replacement and unsealed re-exec.
- [x] Verify launch evidence for native `posix_spawn`, descriptor-based exec, and shebang scripts on Linux and Linux LTS. Check failed exec attempts and scripts passed as interpreter arguments.
- [x] Verify that an interpreter completed a read of a sealed script on Linux and Linux LTS, including reads through an inherited descriptor. Check that open-only, zero-byte and unsealed reads cannot supply a sealed script measurement, and that re-exec clears the evidence.
- [x] Test memory-mapped script evidence on Linux and Linux LTS. Compare userspace faults, cached pages, untouched mappings and kernel prepopulation, and verify that re-exec clears the evidence.
- [x] Compare completed `io_uring` script reads on Linux and Linux LTS for inline execution, worker execution, registered files and SQPOLL. Check that EOF, invalid descriptors and unsealed files cannot supply evidence of a successful sealed read.
- [x] Validate socket and caller identity at TCP and UDP send time on IPv4 and IPv6. Verify that transferring a descriptor does not transfer the original helper’s launch proof.
- [x] Validate launch proof for inline and worker `io_uring` sends. Test whether the kernel request identifies the actual submitter on a shared socket.
- [x] Validate submitter attribution with an inherited `io_uring` ring and with SQPOLL, including `SINGLE_ISSUER` on Linux and Linux LTS.
- [x] Corroborate the live TCP socket before automatically allowing a registered helper. Check both address families while stock OpenSnitch holds the initial packet.
- [x] Extend the registered-helper socket check to UDP. Verify connected UDP and require a one-time decision for unconnected or ambiguous sockets.
- [x] Require a one-time decision when the helper’s TCP or UDP socket has multiple visible process owners. Verify descriptor sharing and release on both IP families.
- [x] Check that the registered helper’s process start time and executable identity agree before and after package and socket verification. Test a live executable replacement that retains its socket.
- [x] Use a Linux process descriptor to detect a registered helper exiting during package and socket verification. Require a one-time decision if the descriptor is unavailable or signals exit.
- [x] Check that an Arch service’s main process or transient scope’s parent stays alive during package and cgroup verification.
- [x] Confirm the registered helper still owns the same TCP or UDP socket after package verification. Require one-time review if its kernel identity changes while the endpoints stay the same.
- [x] Budget both registered-helper socket checks against the OpenSnitch reply deadline and prevent late verification from returning an automatic Allow.
- [x] Apply the same reply budget to Arch helper systemd service and scope queries. Stop before another query or executable verification when the budget is spent.
- [x] Check the OpenSnitch reply budget between live executable hash reads for registered Arch and Flatpak helpers. Discard incomplete fingerprints rather than caching them.
- [x] Apply the reply budget to the signed OSTree reference file for registered Flatpak helpers. Discard interrupted digests and keep checking the pinned signer before using cached bytes.
- [x] Check the reply budget while reading registered Arch helpers’ pacman manifests. Cache only a completed scan so a matching record cannot hide a later duplicate.
- [x] Apply the OpenSnitch reply budget to direct fingerprint, managed app, Arch package, and Flatpak publisher checks. Refuse automatic allowances after the verification budget expires.
- [x] Use the same budget to identify managed apps at new paths. Deny and explain timed-out lookups even in Silent Allow mode.
- [x] Package opt-in verification of the original creator and first executable for sealed native helpers outside package and protected systemd scopes.
- [x] Verify and enforce native helper launch relationships outside package deployments and protected systemd units on configured TLS routes. [Native helper launch proof](packaging/tls-relay.md#native-helper-launch-proof)
