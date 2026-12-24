# GTKSnitch user guide

[Project overview](../README.md) · [Project website](https://eboye.github.io/gtk-snitch/)

## Run

For distro packages, AppImage, or a standalone Flatpak, see the [Linux packages guide](packaging.md).

On Ubuntu 24.04, use the release Flatpak to get the required GTK and libadwaita versions. After installing it, run `flatpak run io.github.gtksnitch.Monitor --demo` to try sample traffic without setting up the host helper. [Flatpak setup on Ubuntu](https://flathub.org/en/setup/Ubuntu) · [Download GTKSnitch](https://github.com/eboye/gtk-snitch/releases/latest)

For a source checkout, install Python 3, PyGObject with its Cairo bindings, Pycairo, NumPy, GTK 4.16 or later, libadwaita 1.7 or later, and librsvg with its GObject introspection bindings. Live monitoring also uses `ss` from iproute2. On Arch Linux the packages are `python-gobject`, `python-cairo`, `python-numpy`, `gtk4`, `libadwaita`, `librsvg`, and `iproute2`. The NumPy package is `python3-numpy` on Debian, Ubuntu, and Fedora.

After installing the system GTK and Cairo bindings, run these commands from the checkout to install the Python requirements into a virtual environment.

```sh
/usr/bin/python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
```

Install your distribution's Python venv package if the first command reports that venv or ensurepip is unavailable. `./run` uses the interpreter set by `GTK_SNITCH_PYTHON` when supplied, otherwise `.venv/bin/python` when present, then `/usr/bin/python3`. Install NumPy into the interpreter that `./run` uses.

```sh
./run
```

Run `./run --demo` to show the original fictional connections from Belgrade.

Use `./run --fullscreen` for the live map without toolbars or panels. Use `./run --screensaver` for the same view with the pointer hidden and a request to keep the display awake while fullscreen. The desktop may delay automatic locking while this mode is active. **Escape** or **F11** returns to the regular view. You can also press **F11** or use the fullscreen button on the map to enter fullscreen from the app. [GTK idle inhibition](https://docs.gtk.org/gtk4/flags.ApplicationInhibitFlags.html)

The live map centers on the device until you choose a view by panning, zooming, or using a map control. GTKSnitch restores that chosen center and zoom when you reopen the regular window. Map-only fullscreen still centers on the device. GTKSnitch requests a fresh, city-level origin from the desktop Location portal. On Arch Linux, the optional packages for this are `libportal` and `libportal-gtk4`. If the portal cannot supply a location, GTKSnitch asks ipify for the public IP of your connection and looks it up in the offline GeoIP database. An IP estimate can reflect a VPN or your ISP's network. The map labels the source and uses a schematic device marker while a fix is pending or unavailable. [Desktop Location portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Location.html) · [ipify](https://www.ipify.org/)

Hover over the floating map summary or focus it with the keyboard to reveal **Change origin**. Choose **Set origin** when the current location is unavailable. **Reset origin** clears a manual origin, detects the location again, and centers the map when a fix is available. Click the **Connection map** title or its chevron to slide the summary closed or open. GTKSnitch remembers that choice and keeps a manually chosen origin for when automatic location is unavailable on a subsequent launch. Drag to pan, scroll to zoom, or use **Fit open connections** to frame the current peers. Select a route line or connection row to inspect its endpoint.

The Flatpak includes Vulkan globe support. For Vulkan rendering from a source checkout, install [requirements-vulkan.txt](../requirements-vulkan.txt) into the Python environment used by `./run`. GTKSnitch uses a hardware Vulkan device when available and falls back to the CPU renderer otherwise. At large window sizes it reduces terrain texture resolution during rotation or dragging, especially in fullscreen. Labels and routes stay at display resolution. The terrain returns to full resolution when the view settles.

When a connection uses an address on an active Linux tunnel such as WireGuard or OpenVPN, the map and globe show its VPN leg separately from the route to the destination. Traffic sourced through the regular interface stays direct on split-tunnel networks. GTKSnitch estimates the exit by asking ipify for the public address through that tunnel and looking it up in the offline GeoIP database. It caches the result per tunnel and IP version. A private-only tunnel can show **VPN · Exit unknown** when it cannot reach the public IP service. **Details** shows the tunnel interface even for connections to private destinations. If the IP-based device origin matches a VPN exit, use **Set origin** to place the actual device. [ipify](https://www.ipify.org/)

The three header toggles control the process panel on the left (**Ctrl+1**), connection list below the map (**Ctrl+2**), and details panel on the right (**Ctrl+3**). The side panels span the full window height alongside the map toolbar. Drag the inner edges of the side panels to resize them, or drag the divider below the map to resize the connection list. You can also focus a side handle and use the left or right arrow key. The side panels open as resizable drawers on narrow windows. Double-click a connection or press **Enter** on its row to open details.

## First-time setup

The first regular launch opens **GTKSnitch Setup**. The wizard introduces the live map, history, and firewall, then lets you choose an appearance, a retention period, and whether to fetch website icons. **Finish Setup** saves your choices. **Skip Setup** keeps your current preferences. Existing installations can open **Settings → Setup Wizard…**, run `./run --setup`, or run `flatpak run io.github.gtksnitch.Monitor --setup`.

**Linux setup** checks the host helper, live socket access, the OpenSnitch connection, nftables, tracing, packet capture, encrypted DNS, and the optional UDP relay. Choose **Install…** on a missing package, review the package names, and authorize the install in your desktop’s Polkit prompt. The wizard uses the host package manager and checks readiness again when it finishes. Direct installation supports selected packages on Arch, Debian, and Fedora families. OpenSnitch still needs the service setup shown in its row.

Expand an item for copyable commands, including tools that need manual setup. **Open Terminal** opens a blank host terminal when available. Run the command you need, authenticate in the terminal if `sudo` asks, then use **Check Again**. For helper installation from a standalone bundle, open a terminal in the source checkout and run the command shown in the wizard.

## Flatpak

Build and install the GNOME 51 Flatpak and its native helper for the current user. The installer uses the configured Flathub remote for runtime dependencies and needs `flatpak-builder`, a systemd user session, and host Python with PyGObject. The helper uses host `ss` for monitoring, optional `traceroute` for route hops, and the installed firewall tools for rules.

```sh
./packaging/install-flatpak
flatpak run io.github.gtksnitch.Monitor
flatpak run io.github.gtksnitch.Monitor --fullscreen
```

The installer also exports `GTKSnitch.flatpak` under `${XDG_CACHE_HOME:-$HOME/.cache}/gtksnitch/flatpak`. On a second machine, install the bundle with `flatpak install --user GTKSnitch.flatpak` and run `./packaging/install-host-helper` from the source checkout for live monitoring and firewall control. D-Bus starts the helper on demand. Its interface exposes socket snapshots, traceroute, and GTKSnitch rule operations. Host firewall authorization still applies. Rules use the same host state as the native launcher.

The installer copies existing native GeoIP and ASN databases into the Flatpak’s data directory when present. The app downloads missing copies and checks for new monthly releases while it runs. The desktop launcher also offers **Control Center**, **Fullscreen Map**, and **Live Map Screensaver**.

### Uninstall

From the source checkout, run `./packaging/uninstall --dry-run` to see the scope. Run `./packaging/uninstall` as your desktop user to choose whether to keep or remove your data and confirm. The guide quits GTKSnitch, restores GTKSnitch-managed DNS, and deactivates its firewall rules before removing the per-user Flatpak and native helper. Resolve any firewall or DNS authorization error it reports before retrying.

- **Keep GTKSnitch data** keeps saved rules, profiles, history, and preferences. Enable the retained rules after reinstalling if you want them applied again. If encrypted DNS was configured, the previous resolver settings are saved in a private `encrypted-dns-before-uninstall.json` file in GTKSnitch’s state directory.
- **Remove GTKSnitch data** removes GTKSnitch-managed rules and deletes this account’s application data, caches, and Flatpak permissions. The guide can also disable this account’s optional UDP accounting relay using administrator authorization. Shared Linux firewall tools, OpenSnitch, and system relay files stay installed. [Flatpak uninstall options](https://docs.flatpak.org/en/latest/flatpak-command-reference.html#flatpak-uninstall)

## Filter connections

Use **Search connections** or press **Ctrl+F**. Search by process, endpoint, port, PID, city, or country code. Combine words and field searches like `port:443 country:US`, quote phrases such as `city:"New York"`, and add a minus sign to exclude matches, such as `-process:Firefox`. `ip:192.168.0.0/16` matches a subnet.

Open **Filters** to combine network scope, known or unknown processes, transport, IP version, direction, mapped location, socket state, and recently measured traffic. Choose **Public only** to hide local and non-public peers. Click a row in **Top processes** to show its connections on the map and in the table. Click it again or clear the process from **Filters** to restore the other processes. The eye button hides or shows a process. **Clear filters** resets every filter.

Click a destination pin or its label on the map or globe to filter by city, or by country if only the country is known. Click additional pins to include those locations. Click a selected pin again to remove it, or use the clear button beside the location summary to remove the map filter. GTKSnitch remembers the selected locations when you reopen it.

Choose **Filters → From Now** or press **Ctrl+K** to start with an empty view. New sockets appear when GTKSnitch first observes them, and confirmed OpenSnitch blocks use the daemon's event time. Other filters still apply. Turn **From Now** off to return to the full view. Its start time is temporary and resets when you reopen the app.

In **Settings → Keep traffic history for**, choose 15 minutes, one hour (the default), six hours, 24 hours, three days, seven days, 30 days, 90 days, or one year. Choose **Custom…** for any duration from one minute to 365 days. Shortening retention removes older traffic from the chart and saved history. History is saved locally in `gtksnitch/traffic.sqlite3` under the app's XDG state directory and restored when you reopen GTKSnitch.

GTKSnitch encrypts saved connection details and traffic totals with AES-256-GCM using a key held by the desktop keyring. Existing history is encrypted when first opened with the key available. SQLite keeps sample times, counts, and archive resolution readable for retention. Live monitoring continues if the keyring is unavailable, and the Traffic history panel reports when saved history is unavailable. Native installs need Python `cryptography` and the `Secret-1` introspection bindings from libsecret. Flatpak uses the desktop Secret portal. [Libsecret](https://github.com/GNOME/libsecret) · [Secret portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html)

Under **Settings → Connection privacy**, turn on **Share my live connection endpoints** to share destination IPs, ports, and available hostnames in GTKSnitch. The other account must turn on **Show shared connections from other users**. Both settings default to off. Sharing expires when Linux restarts and can be turned off at any time. Shared rows omit process IDs, executable paths, and command lines. The viewer’s traffic chart and saved connection history include their own traffic and Linux system services. Flatpak requires the updated host helper. Linux still controls what other programs can read from its networking APIs. [Linux socket diagnostics](https://github.com/torvalds/linux/blob/master/net/core/sock_diag.c)

When retention exceeds one day, GTKSnitch keeps detailed samples for the latest 15 to 30 minutes and groups older activity by application and destination into 15-minute intervals for the first seven days and hourly intervals after that. Traffic totals and recorded OpenSnitch verdicts are included in the summaries. Busy captures can reach the storage limit sooner. At any retention, reaching the limit groups the oldest detailed samples into 15-minute summaries first, and GTKSnitch removes the oldest history only if that is not enough.

A computer can start with the wrong time until it synchronizes its clock. GTKSnitch waits for that before it removes expired history, for up to an hour after startup. If a saved sample is damaged, GTKSnitch skips it, reports it in the Traffic history panel, and keeps saving new history.

Use the arrows below **Traffic history** to page through earlier or later traffic. The time-span menu ranges from approximately 48 seconds to one year per page. Choose **Live** to jump to the latest samples.

Drag across the chart to select a time range. The map, connection list, and process sidebar show connections that appeared, transferred measured data, or were blocked by OpenSnitch in that range. The chart stays on the selected time while capture continues. The clear button removes the range filter and keeps the current page open. With the chart focused, use the arrow keys to select a bar, **Shift+arrow** to extend the range, and **Esc** to clear it.

Use **Export selected traffic as CSV** beside the selected time range to save the matching connection summaries. The file includes the range in UTC, application, destination, state, recorded verdict, and uploaded and downloaded bytes. Byte counts are blank when GTKSnitch could not measure them. The exported CSV is plaintext.

While a range is selected, the chart and map show the measured upload and download totals for visible connections. The connection list shows and sorts by bytes transferred in that range, **Top processes** ranks apps by measured traffic, and the inspector shows totals for the selected connection and its destination. A dash indicates unavailable measurements.

Connection filters and search apply to the table, map, **Top processes**, overview totals, and recent traffic chart. The process shortcuts stay available so you can switch or unhide a process. Changing filters recalculates the recent chart samples from the connections that match.

Click the hop count next to a destination in **Connections** to open its saved hops in **Details**. Use **Filters → Traceroute → Traced routes only** to find saved traces, including closed connections and routes hidden on the map.

Right-click a connection and open **Filter connections** to show only that app, domain, or IP. The **Only this domain** and **Only this IP** actions replace the search text and keep the other filters active. **Hide this app** adds the app to the hidden process list. **Hide this domain** adds a `-domain:` search term that excludes the registered domain and its subdomains while keeping other search terms. Choose **Clear filters** in the same menu to reset all connection filters.

Right-click a **Connection Log** entry or focus it and press **Shift+F10**. **Allow connection…** and **Block connection…** open a prefilled firewall rule for review. Copy the full entry, the process name, or the hostname when available. **Filter connections by process** and **Filter connections by hostname** open the **Connections** pane with the chosen filter. The hostname shortcut uses `hostname:` for an exact match, including recorded OpenSnitch names and attributed service names.

Choose **Delete matching history…** from a connection or log entry’s context menu. For multiple entries, choose **Select log entries** in the log toolbar, select rows with Ctrl-click or Shift-click, then choose **Delete selected history…**. Confirm to remove matching recorded traffic and events, including matching app-and-destination summaries. The active date range stays selected and its totals and peaks are recalculated. Active connections continue to record new traffic.

Open **Needs Review** next to the connection filters to review recently observed endpoints with no matching GTKSnitch rule. Choose **Process** or **Destination** under **Group by**. **Create rule…** opens a single rule for the group, where you can choose its action, duration, and profile. A process group matches a verified executable across destinations through OpenSnitch. A destination group matches all apps by an observed domain and its subdomains, an exact observed hostname, or an exact IP when hostname evidence is unavailable. Incoming endpoints and processes without a single verified executable can still be reviewed individually.

Expand a group to see its endpoints and their first and last seen times. **Allow…** and **Block…** open the rule editor for one endpoint. **Dismiss** remembers the endpoint across restarts. Select **Filters → Review → Needs Review** to show pending endpoints in the monitor. The inbox uses the configured traffic retention and keeps up to 500 recently observed endpoints.

If a socket identified by its kernel cookie loses its reported hostname, Needs Review switches that suggestion to the IP address. When an OpenSnitch hostname report matches multiple live sockets with the same endpoints and process, GTKSnitch discards it for live attribution. A fresh report can be used once only one socket matches. The dialog checks the current evidence again when you open a rule editor from it.

Use **Search processes** to narrow the sidebar list by name. GTKSnitch restores this search when you reopen the window. It only affects the sidebar process list.

The **Destination** column shows the reverse DNS hostname and network organization when available, along with the numeric endpoint. Select a connection to see those fields and its ASN in the inspector. Use filters such as `host:dns.google`, `org:cloudflare`, and `asn:AS13335`. Reverse DNS uses the system resolver for public peers and caches names across restarts for 24 hours and misses for 15 minutes. The organization comes from a local ASN database and may be a hosting or network provider. An IP or its reverse DNS entry can serve several sites.

The **Ads** and **Tracker** badges indicate a hostname match in a public filter list. Open **Filters → Classification** to show ads, trackers, both categories together, or unclassified destinations. The equivalent search terms are `category:ads`, `category:tracker`, `category:classified`, and `category:unclassified`. Details shows the matching lists. GTKSnitch uses rules for whole hostnames and skips rules that require browser context such as a URL path. A connection with an unknown hostname or a shared server may remain unclassified. These badges leave firewall rules unchanged. [EasyList and EasyPrivacy by the EasyList authors](https://easylist.to/) · [uBlock Origin Privacy](https://github.com/uBlockOrigin/uAssets/blob/master/filters/privacy.txt) · [AdGuard Base and Tracking Protection](https://github.com/AdguardTeam/AdguardFilters)

GTKSnitch refreshes its local copies of the lists daily while the app is running. Failed downloads leave the previously downloaded lists available. Hostname matching runs locally.

Open **Blocklists** in the window header to turn **Label** on or off per list. **Add list…** accepts HTTPS subscriptions in Adblock syntax, hosts-file format, or one hostname per line. Choose whether a custom list identifies ads or trackers. **Block** applies that list through a connected OpenSnitch daemon. **Stop blocking** removes its rule. OpenSnitch blocks exact hostnames it can identify, so a hostname match depends on the daemon’s DNS visibility. GTKSnitch’s global firewall toggle pauses list rules with the other firewall rules, and reset removes those rules and restores the default subscriptions. [OpenSnitch domain lists](https://github.com/evilsocket/opensnitch/wiki/block-lists)

The live app saves search, filters, panel sizes, and which panels are open as you change them. Docked panels and narrow-window drawers have separate preferences. GTKSnitch restores the regular window dimensions and maximized state on launch. Map-only fullscreen keeps the saved regular window size. **Clear filters** also clears the saved filters. With connection filters cleared, previously seen processes stay in **Top processes** for the current session and move below the active processes when their socket count reaches zero.

Open a blocking list’s entries from **Blocklists** or from **Why was this blocked?** on a reported OpenSnitch event. Search installed entries and review recorded hit counts and last-used times. An exact-hostname exception creates a High priority OpenSnitch allow rule in Firewall. For an app with a verified executable, the exception can be scoped to that app.

Choose **Blocklists → All entries** to search across all installed blocking lists. Each hostname appears once with the lists that contain it, the total recorded hits across those lists, and the latest match time when available.

The entry browser can filter for **Needs review**, **Enabled**, **Disabled**, or **Used** entries. Newly added hostnames in refreshed blocking lists are marked **Needs review**. Use the entry menu to **Approve entry**, which clears the flag across installed lists, or **Disable entry**, which excludes the hostname from blocking. Approval leaves the current blocking state in place. **Show matching traffic** applies an exact hostname filter in the dashboard. Other dashboard filters and the selected time range still apply. [OpenSnitch list matching](https://github.com/evilsocket/opensnitch/blob/master/daemon/rule/operator_lists.go)

Choose **Disable entry** on a hostname to exclude that exact hostname from every subscribed blocking list. The entry stays visible with its recorded hits. **Enable entry** removes the exclusion. The choice is saved on this device and applies through restarts, list refreshes, and newly installed lists. Separate firewall rules and Ads or Tracker labels still apply. OpenSnitch picks up the change on its next list reload. [OpenSnitch list reloads](https://github.com/evilsocket/opensnitch/wiki/block-lists)

## Terminal commands

Run `./run cli --help` from the checkout. In the Flatpak, replace `./run` with `flatpak run io.github.gtksnitch.Monitor`. Run traffic commands from the same installation that recorded the history, with your desktop keyring unlocked.

```sh
./run cli traffic export --since 2026-11-30T18:00:00Z --until 2026-11-30T19:00:00Z > traffic.csv
./run cli traffic stream --query 'process:Firefox'
./run cli profiles list
./run cli rules list
```

The traffic commands write CSV with one row per connection in each recorded sample. Time bounds use the end of the sample, so archived intervals remain whole. `--since` is exclusive and `--until` is inclusive. Both are optional for export. Stream follows samples as GTKSnitch saves them, normally in batches about ten seconds apart while the app is recording. With no `--since`, it starts at the current time. Press **Ctrl+C** to stop. Traffic hidden at capture is omitted. The CSV is plaintext.

The rule and profile commands use the installed host helper and return JSON. Use the IDs from `list` with `rules enable RULE_ID`, `rules disable RULE_ID`, `rules move RULE_ID PROFILE_ID`, `profiles activate PROFILE_ID`, or `profiles rename PROFILE_ID NAME`. Use `profiles create NAME` to create a profile. The reserved profile ID `shared` selects shared rules only when activating, or makes a rule shared when moving it. Managed-account restrictions and firewall authorization apply.

## Live routes and capture

Open mapped routes have a thin flowing stripe inside the line. Recently measured TCP transfers brighten the stripe and move it in the direction of the transfer. The motion stops when the next snapshot reports that the connection closed. GTK's reduced-motion and animation settings keep the lines still.

Hover over a route to highlight it and show its process, destination, and endpoint. Click a route line, map destination, or connection row to pan and zoom in or out until the full route is framed. Other routes stay dimmed. Click the selected route, destination, or row again, click an empty part of the map, or press **Escape** to clear the selection and return to the previous pan and zoom. Dragging or zooming manually leaves the map at the new view. Use **Fit open connections** to go back to an overview.

GTK selects the renderer for the desktop. With a GPU renderer, GTK can reuse the basemap texture and route masks across animation frames. The offline basemap is rasterized when the map view or theme changes. Run `GSK_RENDERER=cairo ./run` to explicitly use software rendering. [GTK renderer settings](https://docs.gtk.org/gtk4/running.html)

The live view combines socket snapshots with Linux socket-close events. Close events capture supported short-lived flows and final TCP counters. A TCP connection that opens while GTKSnitch is monitoring counts from its first byte. For connections that were already open, counting starts at the first snapshot. When Linux connection tracking supplies direction data or UDP byte counts, GTKSnitch uses them in the connection list, details, and traffic chart. Direction and byte counts show as unknown when Linux supplies no evidence. Private and unresolved endpoints remain in the connection table. [Linux socket diagnostics](https://github.com/torvalds/linux/blob/master/net/core/sock_diag.c)

On a systemd host, run `sudo ./packaging/install-udp-accounting` to enable accounting for newly tracked flows and install a read-only relay for your user. For Flatpak, also update the native helper with `./packaging/install-host-helper`. The **UDP** connection rows show IP-layer totals and current rates for tracked, connected sockets owned by your user, root, and accounts in systemd’s system and dynamic service UID ranges. Existing flows may need to reconnect before they have counters. [Linux conntrack settings](https://docs.kernel.org/networking/nf_conntrack-sysctl.html) · [systemd account ranges](https://systemd.io/UIDS-GIDS/)

The UDP installer builds a kernel observer with Clang’s BPF backend, Linux headers, and libbpf 1.x development headers. On hosts with cgroup v2 and eBPF support, GTKSnitch shows one **UDP peer** row per observed peer of an unconnected socket. The observer also supplies totals for connected UDP and preserves recent counters after either type of socket closes between snapshots. These entries show up as **Closed** in Connections and contribute bytes to the traffic chart. If no process snapshot identifies a socket's owner, GTKSnitch can show the name and PID recorded when the socket was created. This appears as **Socket creator** in Details. The totals include IPv4 or IPv6 and UDP headers. Active peer rows expire after 30 seconds without traffic. [Linux cgroup BPF programs](https://docs.kernel.org/bpf/libbpf/program_types.html)

When the kernel supports BPF LSM executable lookup, GTKSnitch also retains the creator’s executable path and shows it in **Details → Executable** after the process exits. [Linux BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html)

**Details → Parent process** shows the name and PID of the socket creator’s parent at socket creation, when that parent is within the relay’s account scope. With BPF LSM executable lookup, **Parent executable** shows the path recorded at the same time. The detailed connection history keeps these values after both processes exit.

Expand **Process tree** in the connection or log details to see the captured lineage from its oldest recorded ancestor down to the socket creator. Each process shows its executable path and a quoted command line when the kernel can capture them. Use **Copy process tree** or **Save process tree…** for plain text. Their arrows offer **Copy as JSON** and **Save as JSON…** for structured output with argument arrays and capture flags. The copy button beside an individual command line copies its captured arguments. GTKSnitch keeps up to 4 KiB of arguments per process and adds an ellipsis to truncated command lines. GTKSnitch records up to 64 ancestors and marks the tree as partial when earlier ancestors are unavailable or fall outside the account scope.

When OpenSnitch is connected, GTKSnitch also shows the daemon's recent deny and reject events. These are listed even when the attempt never produced an open socket. Mapped attempts have a red dashed route, and selecting one shows when OpenSnitch blocked it and the rule name when available. Filter by **Firewall → Confirmed by OpenSnitch** or search for `firewall:opensnitch`. Repeated attempts by the same process or executable to the same destination are grouped, and GTKSnitch retains up to 256 recent routes for five minutes. These entries do not contribute to live speed or byte totals.

GTKSnitch checks socket owners reported by `ss` and matches unreported owners against readable `/proc` file descriptors. It shows all confirmed owners for shared sockets, and the executable path when available. For sockets without a readable PID, it can display the kernel-reported service or app scope. The inspector distinguishes that attribution from a confirmed PID and labels a retained owner from an earlier snapshot as historical. **Process identity** can filter by confirmed PID or service attribution, and `unit:redis.service` searches socket groups. The app runs with the desktop user's permissions.

Choose **Explain connection…** from a route or row’s context menu, **Details**, **Recorded details**, or the Control Center. It separates recorded facts from clues such as reverse DNS and shared infrastructure. **Read local app metadata** shows declarations from an installed desktop entry when its executable uniquely matches the recorded process. The Flatpak reads installed entries through the native helper. Declarations are claims from the installed entry.

For a public peer, **Online research** offers a search for the recorded IP or the registrable domain derived from available hostname evidence. GTKSnitch previews the exact query and URL. **Search in browser** opens the DuckDuckGo search after you confirm. The query contains the chosen public identifier and static search words. [DuckDuckGo search parameters](https://duckduckgo.com/duckduckgo-help-pages/settings/params)

Developers can add these entries to their installed `.desktop` file. Each key contains a semicolon-separated list of `destination=text;` entries. [Desktop entry extensions](https://specifications.freedesktop.org/desktop-entry/latest/extending.html)

```ini
X-GTKSnitch-Network-Purposes=api.example.com:443/tcp=Synchronize settings;*.updates.example.com=Check for updates;
X-GTKSnitch-Network-Block-Consequences=api.example.com:443/tcp=Settings sync will stop;
```

Selectors accept an exact observed hostname, a descendant wildcard such as `*.updates.example.com`, or an exact IP address. Use brackets for IPv6. A selector can specify a port, `/tcp` or `/udp`, or both. Each key prefers exact selectors, then the longest matching wildcard, then the greatest number of port and protocol qualifiers. Conflicting declarations at the same rank are omitted. Reverse DNS and inferred service names are clues in the explanation and are excluded from declaration matching.

### Route hops

Select a connection and click **Trace route** in **Details**, or choose it from the right-click menu on a map line or **Connections** row. Use **Trace again** in the menu to refresh a saved trace. GTKSnitch runs a bounded, numeric UDP probe with the optional `traceroute` command and routes the line through responding hops that have an offline GeoIP location. The **Show traced route** button shows the hop count and opens a scrollable list of addresses, timeouts, and round-trip times. Click **Hide traced route** to collapse it. **Route on map** hides or restores the map overlay using the saved result. Traces and their map visibility are saved locally across restarts. Find traces for closed sockets in **Connections** under the **Closed** state. The map still follows your filters. Dashed segments indicate gaps in the trace. The UDP probes can follow a different path from the monitored socket, and the hop locations are approximate.

The right-click menu on a map line or a **Connections** row offers **Show traced route** or **Hide traced route** to control the saved route’s map overlay. The menu item shows the number of hops, including timeouts. To remove the trace, choose **Delete saved route…** from the same menu or in **Details**, then confirm with **Delete route**.

Choose **Capture packets…** from a live TCP or UDP connection’s context menu to save a Wireshark-readable **.pcap**. The capture uses both endpoints and both directions, includes up to 512 packets over 15 seconds, and can be cancelled. Install host `tcpdump`; the desktop may ask for administrator authorization to start it.

## Firewall rules

The toolbar shield opens the resizable **Firewall** panel. The **Block** and **Allow** tabs let you search rules, check expiration times, and add or remove entries. Select **New rule** for a manual entry, or use **Firewall rule…** in the details panel to start from an observed connection. Match an exact IP, optionally with a TCP or UDP port. With OpenSnitch connected, you can also match an executable at that destination or across all outgoing destinations. **Snooze** blocks for an hour or a day.

For outgoing destination rules, enter up to 64 comma-separated IP addresses. **OpenSnitch** also supports lists of exact hostnames or lists of domains. Turn on **Match destination ports**, choose TCP or UDP, and enter one port or an inclusive range such as `8000-8010`. The port selection applies to every destination in the rule. **nftables** applies the group in one transaction. **firewalld** uses one rich rule per destination and rolls back completed changes if a later destination fails. [nftables sets](https://wiki.nftables.org/wiki-nftables/index.php/Sets) · [firewalld port ranges](https://firewalld.org/documentation/man-pages/firewalld.richlanguage.html#port)

In **Top processes**, right-click an app and choose **Rules affecting this process**. The same action is available in live and recorded connection details. The view includes saved rules for the app’s known executables, even when the app has no open connection. It also includes shared rules that match current or recently observed connections, with separate labels for recorded OpenSnitch verdicts and possible hostname matches. The normal rule tabs, search, and priority filters still apply. Use **Clear process scope** to return to the full rule list.

Use **Bulk edit…** in Firewall to select rules from the current view. You can enable or disable them, move them to another profile, or do both together. Search or filter to narrow the selection first. GTKSnitch checks the selected rules and the destination profile for conflicts before applying changes. Subscribed blocklists are managed separately in **Blocklists**.

For outgoing **nftables** rules, **Accounts** lets you choose **All users**, **Current user**, or **System accounts** for an IP, an IP and port, or a company network. **Current user** matches sockets owned by the Linux account running GTKSnitch. **System accounts** matches root, UIDs 1–999, and systemd dynamic service UIDs 61184–65519. Those rules apply across apps in the matching accounts. For the same endpoint, **Current user** takes precedence over **System accounts**, then **All users**. Comparing different endpoints, an IP, port, and protocol match still runs before an IP-only match. Existing rules keep **All users**. Restoring a **Current user** rule uses the account that restores it. [nftables socket UID match](https://netfilter.org/projects/nftables/manpage.html) · [systemd UID ranges](https://systemd.io/UIDS-GIDS/)

For incoming traffic, select **nftables → Incoming** in the rule editor. Choose TCP or UDP, enter a local port or inclusive port range, and optionally enter a source IP address or CIDR. Enter **Local IP address** to apply the rule on only that address across apps. When editing from a connection, **Use Detected** can fill in its local address. Use **Incoming interface** to match packets arriving on an exact interface name, such as `enp3s0` or `wg0`. To scope a link-local address, enter the address and interface in their separate fields. Among endpoint rules, a narrower source network takes precedence, followed by a specific local address, a specific incoming interface, and Allow at equal scope. A specific interface appears as a possible match in **Applicable rules** because packet ingress is unavailable in socket snapshots. An Allow rule creates an exception to GTKSnitch’s own blocks. Incoming rules support timed rules or rules that last until reboot. [nftables interface matching](https://netfilter.org/projects/nftables/manpage.html#META%20EXPRESSIONS)

To scope an incoming port, enter the **Listener cgroup** of a running app, service, or system socket unit. Examples include `/system.slice/example.service`, `/system.slice/example.socket`, and `/user.slice/user-1000.slice/user@1000.service/app.slice/app-example.scope`. **Use Detected** fills it in when the selected connection has a supported cgroup path. GTKSnitch checks that the cgroup owns a TCP or UDP listener on that port. For a `.socket` unit, the system manager must report the same active, root-managed cgroup and the same listener protocol, port, and binding as the kernel. The rule expires when that cgroup instance ends. [nftables socket expression](https://netfilter.org/projects/nftables/manpage.html#SOCKET%20EXPRESSION) · [systemd socket units](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html#Socket%20Unit%20Objects)

When saving a `.socket` rule, GTKSnitch checks that the unit’s invocation and configured bindings for the rule’s protocol and port agree before and after reading the kernel listeners. Every configured binding for that protocol and port must have a live listener in the unit’s cgroup. If a reload left a binding inactive, check that the unit is listening on all configured addresses before retrying. [systemd unit properties](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html#Unit%20Objects)

New `.socket` rules record the verified invocation and listener bindings. GTKSnitch checks both before changing an active rule or activating a saved rule. If a reload leaves the live listeners out of sync, restore the original configuration or remove the rule and create one for the current listener. Rules saved before invocation tracking use their original cgroup check. [systemd runtime cycle identifier](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#%24INVOCATION_ID)

Listener rules support specific addresses and observed wildcard bindings on IPv4, IPv6, or both. New rules match the addresses and wildcard families verified at creation, even when the cgroup is the only owner of the port. A source IP or CIDR must use a verified family. Saving a rule for an IPv6 wildcard requires socket diagnostics that show whether it also accepts IPv4. The rule list shows the verified families and addresses. Known owners can share a port when their verified bindings use different IP families or distinct local addresses. For shared systemd manager sockets and user-managed `.socket` units, a rule scoped to the local IP or incoming interface can distinguish packets on different addresses or interfaces. Listeners sharing an identical endpoint on the same interface remain subject to the same endpoint rule. Choose **Listener cgroup** for a verified listener, or use the local IP and incoming interface fields for an endpoint rule.

GTKSnitch rejects a new listener-cgroup scope when its configured or live binding is tied to a network interface. For example, an IPv6 address with a zone such as `fe80::1%eth0` needs an interface-aware rule.

On hosts with the optional systemd live listener snapshot patch and GTKSnitch listener guard, select **Verified socket unit** in the Firewall Rules editor. Choose the system or current user manager, an active `.socket` unit, and one local TCP or UDP port. GTKSnitch verifies the live listeners before saving and rechecks that identity on activation. Create a new rule if the unit restarts. [Socket-unit blocks](../packaging/listener-guard.md)

Administrators can opt in to a host TLS relay for exact TCP destinations. It verifies the hostname on the individual connection even when OpenSnitch decides the flow without prompting. A protected route can also require the independently measured launch of a native helper. [Verified TLS relay setup and scope](../packaging/tls-relay.md)

On systemd 262.2, administrators can move a system socket unit’s listeners into a dedicated cgroup using `NFTSet=`. Prepare a persistent nftables set of type `cgroupsv2` and reference it under `[Socket]`, for example `NFTSet=cgroup:inet:filter:example_listeners`. Reload systemd and restart the socket unit to open its listeners in the dedicated cgroup. GTKSnitch can then verify that cgroup when the local bindings meet the same address and overlap checks as other listener rules. This setup applies to the system manager. [systemd NFTSet configuration](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html#NFTSet=)

Listener-scoped rules take precedence over GTKSnitch’s broader incoming rules. They expire when their timer runs out, the cgroup disappears, or the system restarts. Create a new rule for the next app or service instance. Backups exclude these instance-bound rules.

To require a fingerprint, edit an executable-scoped **OpenSnitch → Allow** rule and enable **Verify executable fingerprint**. GTKSnitch stores SHA-256 and checks the running executable when an outgoing request reaches its helper. Alert and Silent modes can show a one-time prompt if the file changed or cannot be verified. When the helper handles a mismatch without a one-time answer, it blocks the request. Matching OpenSnitch daemon rules and the daemon’s disconnected behavior still take precedence. After verifying a software update, edit the rule and select **Save a new fingerprint**.

To let an Allow rule follow approved releases and installation paths, enter a **Managed app ID** in the same rule editor. The executable you select when creating the rule must already be approved for that ID. The rule keeps its destination, profile, and duration when an approved release moves to another path.

An administrator creates `/etc/gtksnitch/app-identities.json`. The file and its enclosing directory must be owned by root and writable only by root. The helper runs as your desktop user and needs read access. Directory mode `0755` and file mode `0644` meet these requirements. Give each app a distinct reverse-domain ID and list the SHA-256 hashes of its approved executables. Replace the example hash with the output of `sha256sum` for a verified release.

```json
{
  "apps": {
    "org.example.Client": [
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    ]
  }
}
```

Add a verified release’s hash under the same ID to approve an update. Remove an older hash to revoke it for future requests. Use a dedicated executable for each app because verification covers the main executable’s bytes. GTKSnitch checks the executable of the requesting process when an outgoing request reaches its OpenSnitch helper. A mismatch at the reference path is blocked unless you grant a one-time exception. Unknown binaries at other paths follow normal connection policy.

#### Flatpak publisher verification

For a native executable from a system-installed Flatpak, select **Flatpak publisher** under **Managed identity source** in an executable-scoped **OpenSnitch → Allow** rule. Enter the **Flatpak app ID** and the sandbox executable path, such as `/app/bin/client`. The host helper also needs the OSTree 1.0 GObject introspection bindings. The rule follows releases for the configured app, architecture, branch, executable path, and signing key. [Flatpak commit signing](https://docs.flatpak.org/en/latest/flatpak-builder.html#signing) · [OSTree signature verification](https://ostreedev.github.io/ostree/reference/ostree-GPG-signature-verification-results.html)

An administrator creates `/etc/gtksnitch/flatpak-publishers.json` with a root-owned directory and file that only root can write. Copy the app ref and remote from `flatpak info --system --show-ref --show-origin APP_ID`. Replace the sample fingerprint with the full, uppercase primary GPG fingerprint from a trusted publisher source. The `executable` value is relative to `/app`.

```json
{
  "apps": {
    "org.example.Client": {
      "ref": "app/org.example.Client/x86_64/stable",
      "remote": "example",
      "fingerprint": "0123456789ABCDEF0123456789ABCDEF01234567",
      "executable": "bin/client",
      "helpers": ["libexec/client-worker"]
    }
  }
}
```

GTKSnitch verifies the commit’s recorded app ref, signer, and executable bytes against the requesting process. A store’s developer verification badge is separate from its repository signing key. This scope supports packages installed in `/var/lib/flatpak` and native executables owned by the deployment. User installations, interpreter-based apps whose process runs from `/usr`, and alternate `/app` mounts aren’t supported. Checks run locally when OpenSnitch asks GTKSnitch for a decision. Matching daemon rules still take precedence.

To cover a helper packaged with the app, add its native executable path to the optional `helpers` list and enable **Include registered Flatpak helpers** on the app’s Allow rule. List up to 16 exact paths relative to `/app`. GTKSnitch verifies the helper’s running executable against the same app ref and signer and applies the rule’s existing destination, transport, port, profile, and lifetime limits. The setting is off by default. It uses signed-package membership and does not infer trust from the process tree.

#### Arch package verification

Select **Signed Arch package** under **Managed identity source** to follow signature-validated pacman updates of a native executable at its registered path under `/usr`. An administrator creates `/etc/gtksnitch/arch-packages.json` in a root-owned directory with a root-owned file that only root can write. The host helper needs read access. Use `pacman -Qo /usr/bin/client` to find the installed package name.

```json
{
  "apps": {
    "org.example.Client": {
      "package": "client",
      "executable": "/usr/bin/client",
      "service": "client.service",
      "helpers": ["/usr/lib/client/worker"]
    }
  }
}
```

GTKSnitch relies on pacman’s record of installation-time signature validation. It checks the SHA-256 in the root-owned package manifest and confirms the requesting process is running the installed file. The supported database is `/var/lib/pacman/local`. If the executable moves, update its path in both the catalogue and the rule. [ALPM package metadata](https://man.archlinux.org/man/alpm.7.en) · [ALPM file manifests](https://man.archlinux.org/man/ALPM-MTREE.5.en)

The optional `helpers` list registers up to 16 native executables from the same package. Set either `service` or `scope` to the exact systemd unit name and enable **Include registered Arch package helpers** on the signed Arch Allow rule. This applies the rule’s existing connection scope to eligible helpers. Both executables must verify against the installed package and run as GTKSnitch’s account in the same active, root-managed cgroup with `Delegate=no`. A service needs `Type=exec` or `Type=simple` and `KillMode=control-group`. [Systemd process tracking](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) · [Linux cgroup delegation](https://docs.kernel.org/admin-guide/cgroup-v2.html#delegation-containment)

For a transient scope, set `"scope": "client.scope"` in place of the `service` field. Have the system manager create that dedicated scope and start the app under the desktop account. GTKSnitch checks that the registered main executable is the helper’s live parent when an OpenSnitch request reaches it. This scope checks the live process relationship. A helper with an exited or different parent needs its own rule. [Systemd scope units](https://freedesktop.org/software/systemd/man/latest/systemd.scope.html) · [Linux process reparenting](https://www.man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html)

GTKSnitch also uses a Linux process file descriptor to check that the Arch service’s main process or the transient scope’s parent stays alive during package and cgroup verification. If it exits or the descriptor is unavailable, the registered helper’s request requires a one-time decision.

For automatic TCP and UDP allowances for registered Flatpak and Arch helpers, GTKSnitch checks that the reported endpoints match one live socket and that the helper is its only visible process owner. The socket’s inode and kernel cookie must agree before and after package verification. GTKSnitch also compares the helper’s process start time and executable identity and uses a Linux process file descriptor to check that it is still running. An unconnected UDP socket lacks a fixed peer, and multiple sockets can share a local port. If GTKSnitch cannot confirm the process and unique socket throughout these checks, it requires a one-time decision and blocks unanswered requests that reach the helper.

GTKSnitch reserves 250 ms to reply to OpenSnitch when verifying application identity. That budget covers the registered helpers’ socket and systemd checks, executable fingerprints, Arch pacman manifest scans, and signed Flatpak reference file reads. It also covers matching a managed app whose executable has moved. GTKSnitch discards incomplete fingerprints and denies requests when a managed app lookup runs out of time, including in Silent Allow mode. Verification finished during the reply window cannot grant an automatic Allow.

#### Reviewing individual executable hashes

To approve an update from GTKSnitch, open an executable-scoped rule with a registered **Managed app ID** and choose **Executable hash → Review…**. The dialog shows the executable path and current SHA-256 alongside the previous hash if the watch recorded it and it’s still approved. If there’s only one other approved hash, GTKSnitch can show it as a reference. Once you have verified the release, select **Approve Hash…** and authorize the change in your desktop’s Polkit dialog. The hash is appended to the catalogue and applies to all rules using that ID. For a release installed at a new path, enter the new path in the editor before opening the review.

Choose **Approved hashes → Manage…** to see the hashes for that ID. GTKSnitch marks the hash matching the selected executable when it can read the file. Select **Revoke…** beside the hash you want to remove, confirm, and authorize the change. Revocation affects future requests that use this ID. If you revoke the last hash, the ID stays registered so you can approve another release later.

To replace the displayed old hash during approval, select **Revoke the old hash** and choose **Approve and Revoke…**. One administrator prompt authorizes both changes for that app ID. Leave the checkbox clear to keep both versions approved. GTKSnitch remembers your last successful choice separately for each managed app ID. In **Approved hashes → Manage…**, choose **Reset** to clear one app’s choice or **Reset All…** to clear every app’s choice. **Undo** (**Ctrl+Z**) restores choices from the last bulk reset. **Redo** (**Ctrl+Shift+Z** or **Ctrl+Y**) reapplies that reset to the restored choices. Both preserve choices saved since the operation they reverse.

Turn on **Notify when approval is needed** in the same dialog to watch the selected executable. You can set this from a rule draft without saving a rule. The GTKSnitch host helper installs a per-user background service that checks about every 30 seconds while you’re signed in, including when the app is closed. GTKSnitch sends one desktop alert when a watched executable has a new unapproved hash. Click the alert to open the standalone **Review executable hash** popup without opening the dashboard. The popup checks the current watched executable and offers **Approve Hash…** when approval is still needed.

Install or update the catalogue approver as an administrator from a trusted source checkout. It works with both the native app and the Flatpak host helper.

```sh
sudo install -D -o root -g root -m 0755 gtksnitch/app_identity_admin.py /usr/local/libexec/gtksnitch-approve-app-hash
```

Use **Firewall → Profiles** to create named rule sets such as Home, Public Wi-Fi, or Hotspot. **Active profile** switches manually between them or shows **Shared rules only**. The active profile’s rules apply alongside shared rules. Choose a profile in the rule editor or use the folder button on a saved rule to move it. Renaming or deleting an empty profile uses the controls beside **Profiles**. Blocklists and decisions saved directly from connection prompts are shared. Timed rules keep their original expiry when you switch or move them.

Open the profile menu in the main toolbar to switch profiles or open Firewall Settings. The menu marks the active profile. **Profile connection mode** can override the workspace’s OpenSnitch mode for the active profile. **Rule groups** are reusable sets that can be enabled independently of profiles. Assign a rule to a group in its editor.

Use **Rule groups → Follow URL…** to subscribe to a GTKSnitch group export over HTTPS. Choose **Check for group updates** on a followed group to review additions, updates, and removals. Select which changes to apply. New rules start disabled, and approved updates to existing rules preserve their local enable state. **Stop following** keeps the group and its saved rules. To publish a group, use its **Export group…** action and host the resulting JSON at an HTTPS URL. Each feed supports up to 256 rules and 1 MiB. Subscription URLs and approved revisions are stored locally outside portable backups.

Use **Firewall → Backup and restore** to export a JSON backup of GTKSnitch-managed rules, profiles, and Wi-Fi bindings. Restoring replaces those settings after showing a preview. Subscribed blocklists stay configured. Temporary rules keep their original expiry, and expired rules and rules tied to a previous boot are skipped. **Undo Last Restore** uses the copy saved just before the last successful restore. That copy stays on this device and also brings back rule group subscriptions, rules that last until logout or until a process exits, and listener rules, as long as the login, process, or listener is still running. Blocks for a verified `.socket` unit return turned off, so turn them on again to verify the unit.

Use **Export Selected Rules…** from the same menu to share a subset of rules. **Import Selected Rules…** shows scope, conflicts, and destination profiles and groups before you choose which entries to merge. Imported rules start disabled. Enable them individually from Firewall after review. The original expiry, saved executable fingerprint, and managed app ID are preserved. Managed app IDs use the destination machine’s catalogue.

Open **Firewall → Expired rules…** to search up to 200 expired temporary rules by target, action, profile, or expiry reason. Timed entries show their scheduled expiry. Entries from a previous boot or an ended process or login lifetime show when the rule was created. The archive stays on this device across restarts and backup restores. **Reset GTKSnitch…** clears it.

Open **Firewall → Rule Insights** to review managed rules covered by another rule and permanent OpenSnitch rules whose last recorded match was at least 30 days ago. Coverage checks account for scope, profile, rule ordering, and expiry. They cover OpenSnitch rules and exact nftables allow exceptions. OpenSnitch match timestamps are saved locally across restarts. You can jump from a finding to either rule in the Firewall panel.

Use the trash icon on a redundant rule to remove it directly from Insights, or choose **Remove All Redundant Rules…** to clean up the whole list. GTKSnitch rechecks that a retained covering rule still takes precedence and applies the same action for each removal. An allowance that excludes port 53 cannot provide full coverage for a rule that still matches that port.

Use the trash icon on a stale rule to remove it after confirmation, or choose **Remove All Stale Rules…**. GTKSnitch checks that the rules and their last recorded matches still agree with the findings.

**Undo Last Removal** in Rule Insights restores the newest individual or bulk removal. Use it again to undo the next older removal. The button shows how many steps remain when there is more than one. History survives restarts and preserves later changes to other rules. Temporary rules keep their original expiry, and expired rules are skipped.

Open **Removal History** in Rule Insights to see the rules in each removal. Search by rule target, action, or profile. The **Filters** menu holds the inclusive **From** and **To** dates and **Clear filters**, which resets the search and dates. Use **View** to sort or expand batches and reset the view. GTKSnitch remembers the filters, expanded entries, and checked rules after closing the dialog or restarting. Use **Restore All** on a bulk entry, choose **Restore** beside one rule, or check multiple rules and choose **Restore Selected Rules**. **Select All** checks or clears every rule in the expanded entry.

Open **Selection** at the bottom to check all batches, check matching batches, or clear selections. **Select Matching Batches** checks only entries shown by the current filters and clears hidden selections. Turn on **Selected only** to review checked rules from any batch. Use **Restore Selected Rules** at the bottom to restore them together. The confirmation shows the number of rules and batches, including any selections hidden by filters.

Open **Firewall → Profiles and enforcement → Network profile switching** to assign profiles to saved NetworkManager Wi-Fi, Ethernet, and VPN connections and turn on automatic switching. Choose a fallback profile for unassigned networks or when the network disconnects. The default fallback is **Shared rules only**. A manual choice lasts until the network changes or the monitor restarts. In the Flatpak, the host helper checks for network changes and sends a desktop notification after each automatic profile change, including when the GTK window is closed. Turn off **Show switch notifications** in the same dialog to switch profiles quietly. The helper runs in your login session. Firewall backends can require authorization for a switch. If a switch fails, reopen the network profiles dialog to see the error and save again to retry.

Open **Firewall → Profiles and enforcement → Known networks** to see saved, connected, and previously observed networks in one place. Search by network, connection ID, type, or assigned firewall profile. Filter to connected networks, assigned networks, or networks with history. Expand an entry to see its observed activations. Use the profile selector beside a network to save an assignment, or choose **Use fallback** to remove the assignment. Automatic switching uses the selected profile when that network is primary.

GTKSnitch keeps the latest 256 activation observations locally while the native app or its host helper runs, including when automatic switching is off. Dates reflect when GTKSnitch observed the activation. History is separate from firewall backups. **Reset GTKSnitch…** clears it. [NetworkManager active connections](https://networkmanager.dev/docs/api/1.48/gdbus-org.freedesktop.NetworkManager.Connection.Active.html)

### Managed accounts

Administrators can configure editing locks in `/etc/gtksnitch/managed-accounts.json`. Keep the directory and file owned by root and writable only by root. The file must be readable by managed accounts, for example with modes `0755` for the directory and `0644` for the file. Use Linux user IDs as keys.

```json
{
  "accounts": {
    "1000": {
      "lock_rules": true,
      "lock_settings": true,
      "connection_mode": "default"
    }
  }
}
```

- `lock_rules` locks rule changes, manual profile switching, rule groups, imports and restores, and pausing or resetting rules. Pending prompts can still be answered once.
- `lock_settings` locks GTKSnitch-managed encrypted DNS, network profile assignments and automation configuration, and profile connection modes. Restoring a firewall backup and resetting GTKSnitch also require these settings to be editable.
- Either lock makes `connection_mode` authoritative for GTKSnitch’s OpenSnitch integration. It defaults to `default`. Existing automatic profile switches and timed rule expiry continue.

Current native and Flatpak builds display the policy in Firewall. The Flatpak needs the matching host helper. A missing policy leaves editing available. An invalid or unreadable policy locks both categories and shows an error. These controls apply to GTKSnitch and its helper. System firewall enforcement and restrictions on other tools are managed separately by Linux.

Right-click a route on the live map or a row in the connections list and choose **Block connection…**, **Allow connection…**, or **Snooze connection…**. The rule editor opens with that action selected and the IP and TCP or UDP port filled in. Review the scope and duration, then choose **Apply rule**.

Right-click a row in **Top processes** for the same actions across all destinations. Process rules use OpenSnitch and match an exact executable path. Choose a path if several executables share the name, or enter one if GTKSnitch could not verify it.

Top processes marks active GTKSnitch rules as **Blocked**, **Allowed**, or **Snoozed**. **Some** indicates that a rule matches only certain destinations or executables, and **Mixed** indicates different matching actions. Process-wide rules remain visible for known executables when their socket count drops to zero.

When snoozed, a process badge shows the remaining time. If several snoozes apply, the badge counts down to the next expiry and the tooltip shows when the last one ends.

Choose **Unsnooze process** from its right-click menu to end snoozes for that executable early. When several executables share the name, choose the exact path. Destination rules shared by all processes can be removed in the **Firewall** panel.

Choose **Unsnooze connection…** on a snoozed route or connection row to review and remove its matching snooze rule.

The connections list, details panel, and map tooltip show how much time is left on a snoozed connection.

Choose **Unblock connection…** or **Unblock process…** to review and remove the matching GTKSnitch block. The confirmation shows the affected scope, including shared destinations that apply to all apps.

Choose **Remove allow rule…** to review and remove a matching GTKSnitch allow rule from the same menus.

- Choose **OpenSnitch → All apps → domain** to block a domain and its subdomains. Verify the suggested reverse DNS name before applying. OpenSnitch uses the hostnames it observes in DNS traffic. Direct IP connections and encrypted DNS can bypass domain matching. [OpenSnitch rule operators](https://github.com/evilsocket/opensnitch/wiki/Rules)
- Choose **nftables → All apps → company network** to block or snooze the selected ASN’s public IPv4 and IPv6 ranges. This uses the installed offline ASN database and records the range list when the rule is applied. A provider can have several ASNs, and shared ranges can host other companies. Exact IP and port exceptions from GTKSnitch still apply. [DB-IP ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite)

Under **Profiles and enforcement**, **Enable rules** suspends or resumes enforcement for all GTKSnitch rules while keeping both lists. Timers continue to run while rules are paused. Turning rules off leaves external firewall policies in place. Turn rules back on to add entries.

Choose **Reset GTKSnitch…** in the Firewall panel to remove GTKSnitch rules, saved traffic history, and traced routes and restore the default filters, panels, appearance, and automatic device location. Confirm the reset before it applies. Reset also removes GTKSnitch’s nftables table when its rules are only in expired history. Rules managed outside GTKSnitch stay in place. If the saved rules file is damaged, **Reset GTKSnitch…** and **Restore Firewall Backup…** still work. GTKSnitch removes the rules it can still find, and may ask for administrator approval or for the OpenSnitch daemon to be connected first. It cannot recognize firewalld rules that are no longer readable in the file, so check firewalld for leftovers. A restore keeps the damaged file as `firewall-rules-damaged.json` beside the new one until the next reset. If a backend refuses a removal, the panel reports the error and keeps the remaining records so you can retry.

The connection list labels GTKSnitch policy matches **Blocked** or **Allowlisted**. Use the **Firewall** connection filter or search for `firewall:blocked` to include blocks reported by OpenSnitch and GTKSnitch's policy matches. Recently observed sockets stay visible while a matching block applies. The details panel shows the last observed socket state and the matching rule for policy matches, or the reported verdict for OpenSnitch events.

Choose **Why was this blocked?** in Details, in a blocked connection’s context menu, or in the connection log. The explanation shows the reported OpenSnitch verdict and rule, the automatic mode or one-time decision, or the GTKSnitch policy match when packet-level evidence is unavailable. **View rule** opens the exact saved rule when it’s available. OpenSnitch rules show **Last matched** after GTKSnitch receives a matching event.

**Firewall** and **Applicable rules** show **Recorded matches** for ordinary rules once GTKSnitch receives matching OpenSnitch events. The count follows the saved rule and survives restarts. Older last-match records stay visible, and counting starts with newly received events. OpenSnitch sends a limited event buffer, so the count covers events GTKSnitch received. nftables and firewalld rules have no recorded connection count here. [OpenSnitch statistics protocol](https://github.com/evilsocket/opensnitch/blob/v1.7.2/proto/ui.proto#L68-L92) · [OpenSnitch event buffer](https://github.com/evilsocket/opensnitch/blob/v1.7.2/daemon/statistics/stats.go#L206-L256)

**Applicable rules** in Details and in recorded connection details shows the OpenSnitch verdict when reported and the GTKSnitch rules that match today. The first managed match is marked separately for each firewall backend and policy. The section also shows the default OpenSnitch action for unmatched outgoing connections. Other ranked matches explain what gave the top rule precedence, and matching rules with equal top priority show a tie. Reverse-DNS-only hostname matches are marked possible. Use **Edit rule**, **Disable rule**, **Enable rule**, or **Remove rule** on a saved entry. Disabling preserves the rule and its expiry, and the same controls are available in the Firewall panel.

Hostname-based entries show any OpenSnitch-reported name separately from the verdict. OpenSnitch can get the name from its DNS cache or a port-53 DNS question. The reported name gives a rule matching context and leaves the application connection’s hostname unverified. [OpenSnitch hostname parsing](https://github.com/evilsocket/opensnitch/blob/v1.7.2/daemon/conman/connection.go#L163-L220)

Use **Change priority** in the rule’s actions menu in **Firewall** or **Applicable rules** to select **Normal** or **High** for a managed OpenSnitch rule, or enter a firewalld priority number. High runs before Normal GTKSnitch rules in OpenSnitch. In firewalld, lower numbers run earlier and 0 uses the default action order. GTKSnitch’s nftables rules use a fixed order.

Expand **Rule notes** when creating or editing a rule to record why it exists. **Search rules** searches the notes as well. The rule list and editor show the last modification time after an edit. Editing only the notes saves them locally and preserves the rule’s existing expiry. Backups and rule exports, including exported rule groups, include notes and saved modification times.

Use the sort menu beside **Search rules** and choose **Priority (highest first)** or **Priority (lowest first)**. Rules are sorted by precedence within each firewall or firewalld policy. The sort also applies to the Blocklist and Allowlist tabs and to search results. GTKSnitch remembers your sort order when you reopen the app.

Use **Filter by priority** beside the sort menu to show High, Normal, Low, or Fixed order rules. In firewalld, negative priorities count as High, zero as Normal, and positive priorities as Low. Use `priority:-100` in **Search rules** for an exact firewalld priority. GTKSnitch remembers the menu filter when you reopen the app.

- **nftables** supports destination rules for an hour, a day, or until reboot. GTKSnitch creates its own table and requests Polkit authorization when applying or removing a rule. Allow rules make exceptions within this table. Existing system firewall rules can still block the connection. [nftables reference](https://netfilter.org/projects/nftables/manpage.html)
- **firewalld** supports destination rules for an hour, a day, or permanently. GTKSnitch offers existing active outbound policies configured with ingress `HOST` and egress `ANY`. The desktop firewall can request authorization. [firewall-cmd reference](https://firewalld.org/documentation/man-pages/firewall-cmd.html)
- **OpenSnitch** supports executable and destination rules for an hour, a day, or permanently. GTKSnitch sends changes to the local daemon over a private Unix socket. Use the socket as the daemon's GUI endpoint and close the stock OpenSnitch UI for that daemon. Existing connections may need to reconnect for process rules to take effect. [OpenSnitch configuration](https://github.com/evilsocket/opensnitch/wiki/Configurations)

For OpenSnitch, install the optional Python dependencies in the environment used to launch GTKSnitch. Start GTKSnitch with the bridge enabled, then configure the daemon's `-ui-socket` to the printed address using your service manager.

~~~sh
uv pip install --python .venv/bin/python -r requirements-opensnitch.txt
printf 'unix:%s/gtksnitch-opensnitch.sock\n' "$XDG_RUNTIME_DIR"
GTK_SNITCH_OPENSNITCH=1 ./run
~~~

For the Flatpak, the bridge runs in `gtksnitch-host.service` instead. Set `Environment=GTK_SNITCH_OPENSNITCH=1` in the service’s user override and restart the helper. Install `grpcio` and `protobuf` for the host Python used by the helper. Point `opensnitchd` at the same private user socket. With the daemon connected, choose **OpenSnitch** and an executable scope in the rule editor.

Use **Settings → OpenSnitch Mode** to choose how GTKSnitch handles unmatched outgoing requests for your desktop user. **OpenSnitch Default** uses the daemon’s configured action. **Alert** opens a separate GTK prompt. **Silent Allow** and **Silent Deny** answer without a prompt or a saved rule. When OpenSnitch reports the resulting verdict, **Needs Review** shows the endpoint, verdict, and mode so you can create a rule later. Saved rules still take precedence over these modes.

In **Firewall → New rule**, select **OpenSnitch** and choose **Ask** to prompt for a specific executable, IP address, hostname, or domain, including in Silent Allow and Silent Deny. An Ask rule applies when OpenSnitch sends GTKSnitch an outgoing TCP or UDP request and no saved OpenSnitch daemon rule has already decided it. The prompt shows the matched Ask rule. Choose **Once**, **1 hour**, **1 day**, or **Permanent** before selecting **Allow** or **Block**. A saved answer applies to the current app and the destination you choose under **Scope**. It follows the Ask rule’s profile and group. The original Ask rule can prompt again if you remove the saved decision in **Firewall** or if a timed decision expires. If GTKSnitch cannot present the prompt or it expires, OpenSnitch’s configured default applies. Saved Ask rules appear in the **Ask** tab and can use a duration, profile, or rule group.

Choose **Notify** in the same editor, or from an app or connection context menu, to receive desktop notifications for allowed connections, blocked connections, or both. Click a notification to see the application, verdict, destination, and time in a standalone popup. Choose **Open in Dashboard** to inspect the full connection record. Older alerts show a message if their details are no longer available. Enable **Play a sound** in the rule to hear a short alert with the desktop notification. Notify rules work alongside Allow, Block, and Ask.

Choose **Hide** to keep matching connections off the map, the connection list, and the connection log. While the rule is active, GTKSnitch records new traffic from those connections as an anonymous **Hidden Connections** total. Previously saved samples remain on disk until normal retention removes them.

The alert uses the app’s icon when available and shows the parent process when GTKSnitch can identify it. In Alert or Silent mode, closing the dashboard keeps GTKSnitch running in the background. Open it again from the app launcher or choose **Settings → Quit GTKSnitch** to exit. If the desktop holds a prompt in the background, a notification lets you bring it forward.

Use **Settings → Connection prompt defaults…** to set Compact or Detailed view and prefill the lifetime, scope, and profile for new prompts. The **Details** button shows or hides process information in either view. For ordinary prompts, choose shared rules, the active profile when the prompt opens, or a named profile. You can change that choice before answering. If the default profile is unavailable, the prompt starts at **Once**. Saving in a named profile from the Flatpak requires the updated host helper.

The OpenSnitch prompt also offers **Until this process exits** when GTKSnitch can verify the running executable and process instance. A different instance of the same executable needs its own decision. **Until logout** is available when systemd-logind reports a graphical login for the current account. It expires when that login starts closing or disappears, even if the user service stays running. If systemd-logind does not answer, GTKSnitch keeps the rule. Until it can check the login again, a **Block** still applies and an **Allow** does not. Both options work for **Allow** and **Block**, including answers to **Ask** rules. A **Block** saved this way overrides a verified-executable **Allow** unless that Allow is more specific. The saved decision applies to new requests that reach the GTKSnitch bridge. Existing daemon decisions and the daemon’s fallback when the bridge is unavailable still apply. These rules appear in **Firewall** while active. Backups and rule exports omit them. [Linux process metadata](https://docs.kernel.org/6.10/filesystems/proc.html) · [systemd login manager](https://wiki.freedesktop.org/www/Software/systemd/logind/)

GTKSnitch remembers the last selected duration and scope for each Ask rule and prefills them the next time that rule prompts, even after an app restart. If the saved scope is unavailable, the prompt defaults to the current IP and port for that request and retains the saved scope for future prompts.

Choose **Reset Remembered Choices** in the Ask prompt or on the rule’s row under **Firewall → Ask** to clear its saved duration and scope and return to the global prompt defaults.
In the **Ask** tab, **Reset All Remembered Choices** clears those settings for every Ask rule, including rules hidden by search or filters. **Undo Reset** restores choices cleared by the most recent bulk reset. **Redo Reset** clears the choices restored by Undo that are still the same. Both actions survive reopening GTKSnitch and preserve newer choices.

The shortcuts appear as keycaps beside the buttons in the Firewall’s **Ask** tab. Press **Ctrl+Z** to undo, or **Ctrl+Shift+Z** or **Ctrl+Y** to redo. Text fields use their own editing shortcuts when focused.

Choose **Once**, **1 hour**, **1 day**, or **Permanent**, then select **Allow** or **Block**. For a timed or permanent rule, use **Scope** to choose **This IP and port**, **This hostname**, **This domain**, or **Any destination for this app**. The default matches the app, IP, port, and protocol. The hostname and domain choices use the name reported by OpenSnitch. A domain includes its subdomains, and the host helper uses libsoup 3’s public suffix data to find the registrable domain. Find saved decisions and their expiry times in **Firewall rules**. On ordinary prompts, **Use default** applies the daemon’s default action. The default also applies if an ordinary request expires or the queue is full. The prompt can show four live attempts and lets you choose which one to answer. One app can fill at most three of those places. Saving a rule also answers waiting requests that the rule covers. The answer buttons stay inactive for a moment when a new request appears, so a click meant for the previous one cannot answer it.

OpenSnitch 1.7.2 normally asks about one connection at a time. While a prompt is open, it applies its default action to other connections that match no rule, and GTKSnitch does not see them. If that default is **allow**, those connections go through.

OpenSnitch keeps timed rules in memory only. When it reconnects after a restart, GTKSnitch sends back the timed rules that are still active, with their remaining time.

If OpenSnitch recently reported several names for the same address in your account, the connection prompt lists the competing names and removes hostname and domain scopes. For a hostname or domain **Allow** handled by GTKSnitch, such as a verified-executable rule or a rule that lasts until app exit or logout, a reported name outside port 53 requires a one-time decision even when only one name is reported. **Dismiss** or a timeout blocks the request, and **Why was this blocked?** links to the saved rule. These checks apply to requests that reach the helper. OpenSnitch applies its own rules first and controls the fallback when it is busy or the helper is unreachable. [OpenSnitch decision path](https://github.com/evilsocket/opensnitch/blob/v1.7.2/daemon/main.go#L445-L495)

After **Dismiss**, GTKSnitch reuses the block for retries on the same verified TCP socket for up to eight seconds. A new connection to the same endpoint gets its own review. The socket lookup reserves time for the OpenSnitch reply. If it times out, GTKSnitch saves no retry entry.

When you save **This hostname** or **This domain** from a port-53 prompt, the rule keeps the application, transport, and port from that prompt. The scope shows **TCP port 53 only** or **UDP port 53 only** before you save.

Broad hostname and domain **Allow** rules saved to OpenSnitch exclude port 53, including rules with a port range that spans 53. The rule list shows **Excludes port 53**. GTKSnitch applies the same exclusion when restoring a backup or removed rule, importing selected rules, approving a subscription change, or enabling a disabled rule. To update an older rule that is already active, open it in **Firewall rules → Edit** and save it again. For a broad allowance handled by GTKSnitch itself, the helper still asks for a one-time decision when a DNS question name matches. An unanswered request is blocked and links back to the saved rule.

## Control Center and encrypted DNS

Open **Control Center** from Settings, the desktop launcher, **Ctrl+Shift+M**, or `--control-center`. It shows current upload and download rates, top processes, and recent OpenSnitch blocks. Use **Customize widgets** to show, hide, reorder, or resize each section. Compact, Standard, and Expanded list sizes show up to 2, 4, or 8 entries. Live traffic uses the size to adjust its typography and spacing. The layout and sizes survive restarts. Use the pinned controls to switch profiles or modes, or apply a five-minute rule to a verified app and endpoint from the relevant endpoint row.

Open **Settings → Control Center shortcut…** or use the keyboard button in Control Center to enable the system-wide shortcut. The desktop assigns the keys, with **Ctrl+Alt+M** suggested. Use **Configure in desktop settings…** to change them. An assigned shortcut keeps GTKSnitch running when you close its windows. **Quit GTKSnitch** ends that session, and reopening GTKSnitch restores the preference. Flatpak may ask for background permission. The shortcut uses the desktop’s Global Shortcuts portal. If the portal is unavailable, the dialog offers a command you can assign in your desktop’s keyboard settings. [Global Shortcuts portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.GlobalShortcuts.html)

Move across the five-minute chart in **Live traffic** to see the upload and download totals, top processes, and OpenSnitch blocks for a ten-second interval. Click to hold that interval, or focus the chart and use the arrow keys to step through it. Choose **Live** or press **Escape** while the chart has focus to clear the selection.

Use **Customize widgets** to add **Traffic in the last 24 hours** and **Encrypted DNS**. The traffic widget shows uploaded, downloaded, and combined bytes from the available retained history. It flags retention settings under 24 hours and estimates the portion of a recorded sample that crosses the start of the window. The DNS widget shows the managed transport, configured primary resolver, and status, with a **Settings…** button. Choose **Expanded** to see the current resolver when available, the fallback provider, and any local DNS routes. Resolver transaction counters in **Performance** cover the whole system resolver. [systemd-resolved monitoring interface](https://github.com/systemd/systemd/blob/main/src/shared/varlink-io.systemd.Resolve.Monitor.c)

Add **Denied in the last 24 hours** and **Blocked by lists in the last 24 hours** to review recorded OpenSnitch decisions. Denied includes retained denials and rejections. Blocked by lists counts the subset reported with a blocklist rule. **View in Log…** opens those events and lets you inspect the reported rule. The log’s own search still applies. The widgets flag partial history. They use the existing traffic retention and privacy settings, so missing daemon events, older records without blocklist attribution, and blocks from other firewalls may be absent. [OpenSnitch events](https://github.com/evilsocket/opensnitch/wiki/The-Events-window)

Enable **Settings → Show traffic in system tray** on desktops with a StatusNotifier tray, such as KDE Plasma or GNOME with AppIndicator support. The tray icon shows traffic direction, and the menu shows live upload and download rates plus shortcuts to Control Center, the dashboard, and **Quit GTKSnitch**. Closing the dashboard keeps capture running while the tray is active. [StatusNotifierItem specification](https://specifications.freedesktop.org/status-notifier-item/latest/status-notifier-item.html) · [GNOME AppIndicator extension](https://github.com/ubuntu/gnome-shell-extension-appindicator)

Choose **Pause Rules for 5 Minutes** to temporarily suspend GTKSnitch’s filtering rules. The Control Center shows when they will resume and offers **Resume Rules Now**. Notify and Hide rules continue to run during the pause. The host helper stores the deadline and retries resuming if the daemon disconnects. Timed pause requires the active backends to support resuming without a fresh administrator prompt.

Open **Encrypted DNS** in Settings to choose **DNS over TLS**, **DNS over HTTPS**, or **DNS over QUIC** for the primary resolver. **Fallback transport** defaults to **Same as primary**. You can choose a different protocol and a provider that supports it. All configurations use the systemd-resolved stub. If either resolver uses HTTPS or QUIC, GTKSnitch uses the host `dnsproxy` package and a user systemd service to encrypt both upstream connections. Because system DNS then depends on that service, GTKSnitch enables lingering for your account so systemd keeps your user services running after you log out. It turns lingering off again when you restore system DNS or switch to a mode without the proxy, unless it was already on. If lingering cannot be enabled, the dialog warns that DNS stops when you log out. [systemd lingering](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html) Plaintext fallback is available only for systemd-resolved’s built-in TLS mode. The selected interface controls the DNS route, and upstream connections use the host’s network routing. Add exceptions for local domains on a separate active adapter and test lookups in Diagnostics. **Restore system DNS** restores the saved resolver configuration. A network manager can replace the applied settings after a network change. [systemd-resolved](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html) · [AdGuard dnsproxy](https://github.com/AdguardTeam/dnsproxy)

Under **Direct DNS**, choose **Enable…** to reject TCP and UDP connections on port 53 from the current Linux account unless they go to the systemd-resolved loopback stub. This optional filter uses nftables and requires administrator authorization. The system resolver can still use the per-link DNS routes configured by a VPN. A VPN app running under the filtered account will have its own direct port-53 queries rejected. The filter applies for the current boot and may need reapplying after a firewall reload. Use **Disable** to remove just this filter, or **Restore system DNS** to remove it and restore the resolver settings. [nftables manual](https://netfilter.org/projects/nftables/manpage.html) · [systemd-resolved routing](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)

Direct DNS supports both the dynamic and static systemd-resolved stub files. `/etc/resolv.conf` must list only stub nameservers, and GTKSnitch checks for live TCP and UDP listeners for every listed address under systemd-resolved’s account. A rewrite through the existing symlink or a conflict on port 53 can trigger a warning. The **Direct DNS** row and Control Center’s **Encrypted DNS** widget show compatibility issues while the filter is configured. **Disable** remains available to remove the filter without changing resolver settings. [systemd-resolved stub files](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html#/etc/resolv.conf) · [DNSStubListener](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html#DNSStubListener=)

After a firewall reload or VPN reconnect, choose **Verify** in the **Direct DNS** row to check GTKSnitch’s current nftables table with administrator authorization. The row reports whether the rules match, are missing, or have changed. This is a read-only check of the current rules. Choose **Reapply** to restore the filter while the systemd-resolved stub is active. Reapply a filter enabled by an older release to cover port-53 requests that another firewall rule redirects to a different port. Requests redirected to the systemd-resolved loopback stub still work. [nftables connection tracking](https://netfilter.org/projects/nftables/manpage.html)

AirVPN Eddie’s nftables Network Lock replaces the firewall rules when it activates and restores its earlier snapshot when it deactivates. If Direct DNS was turned off during the VPN session, choose **Verify** after disconnecting. If the old table is present, choose **Remove Filter** and authorize the removal. This removes the current account’s Direct DNS table without changing the resolver settings or other firewall tables. [Eddie’s firewall backup and restoration](https://github.com/AirVPN/Eddie/blob/9db823767377c19d88728af114742018e28e6d1d/src/App.CLI.Linux.Elevated/src/impl.cpp#L584-L642)

Open **Encrypted DNS → Settings → DNS by interface** to see the servers and domains systemd-resolved reports, including interfaces with no DNS settings. Refresh after connecting or disconnecting a VPN. A `~` prefix marks a route-only domain. [systemd-resolved link properties](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html#Link%20Object)

With OpenVPN 2.7.9 and NetworkManager’s OpenVPN plugin 1.12.5, the newer `dns server … resolve-domains` push did not install a split DNS route in our test. In this case, setting the VPN resolver and a route-only domain such as `~work.example` explicitly in the NetworkManager VPN profile restored split DNS. [OpenVPN DNS options](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/) · [NetworkManager split DNS settings](https://www.networkmanager.dev/docs/api/latest/nm-settings-dbus.html)

Select **Custom resolver** for either the primary or fallback. Enter the provider’s TLS hostname, one or more numeric IPv4 or IPv6 addresses, and an optional port. For DNS over HTTPS, enter the path from the provider’s setup instructions, including a profile ID when required. The path defaults to `/dns-query`. GTKSnitch masks it in Settings and keeps it out of process arguments and diagnostics. Custom resolvers require certificate verification. [systemd-resolved DNS server settings](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html) · [AdGuard DNS stamp fields](https://github.com/AdguardTeam/KnowledgeBaseDNS/blob/master/docs/miscellaneous/create-dns-stamp.md)

Under **DNS configuration → Settings for**, select **Default DNS settings** or a firewall profile. A named profile can **Inherit default**, **Use system DNS**, or use **Custom encrypted DNS** with its own resolvers and local domain routes. Saving an inactive profile leaves the current resolver in place. GTKSnitch applies its saved DNS settings when you switch profiles. If a Wi-Fi-triggered switch needs administrator approval, the firewall profile can switch while DNS stays pending. Open **Encrypted DNS** and choose **Apply active profile** to approve or retry the DNS change. **Restore system DNS now** restores the current resolver and disables Direct DNS while keeping the saved profile choices. Choosing **Use system DNS** for a profile keeps the separate Direct DNS filter in its current state.

The DNS dialog’s **Performance** tab shows systemd-resolved counters and offers authenticated per-server details. **Recent Queries** starts an opt-in live log of up to 100 lookups. Closing the dialog stops recording and clears that list. Manual **Test lookup** reports elapsed time; systemd-resolved’s live query stream supplies results without lookup durations.

**Encrypted DNS** in Control Center and the DNS dialog’s **Performance** tab show confirmed encrypted replies from the last 24 hours. GTKSnitch counts replies when its managed proxy identifies the encrypted upstream that answered. This includes the proxy’s startup and diagnostic lookups. Cache hits, failed exchanges, and traffic that goes through other resolvers are outside this count. The systemd-resolved monitor supplies no upstream encryption evidence per lookup, so its own DNS-over-TLS traffic is outside the count. GTKSnitch saves only timestamps and counts locally. Counting continues while the managed proxy runs in the background. In the AppImage, counting needs Python 3.9 or later with SQLite support on the host. Without it, encrypted DNS still works, but replies are not counted. If HTTPS or QUIC was already active before upgrading, apply the DNS settings again to start the new proxy. [dnsproxy upstream selection and logging](https://github.com/AdguardTeam/dnsproxy/blob/v0.86.0/proxy/proxy.go) · [systemd-resolved monitor schema](https://github.com/systemd/systemd/blob/main/src/shared/varlink-io.systemd.Resolve.Monitor.c)

In **Performance → Managed resolver outcomes**, see each resolver’s transport, reply and failure counts, percentages, and how often fallback started. These figures cover the last 24 hours of the current managed proxy configuration. A valid DNS reply, including NXDOMAIN, counts as answered. The proxy’s internal retries stay out of the percentages. GTKSnitch records outcome counts by proxy instance and time. Query names and private resolver paths stay out of these records. The resolver picker lists the operator’s jurisdiction for built-in providers. Custom resolvers have no jurisdiction on file. [Cloudflare](https://www.cloudflare.com/policies/terms/) · [Quad9](https://quad9.net/about/transparency-report/) · [Google](https://policies.google.com/terms) · [AdGuard DNS](https://adguard-dns.io/en/privacy.html)

## Offline IP geolocation

The connection table works independently of GeoIP. With the Python reader installed, GTKSnitch downloads the missing DB-IP City Lite and ASN Lite datasets and checks for their monthly releases at startup and hourly while running. It reloads the updated data automatically and retains existing copies if a download fails. If a lookup finds a dataset damaged, connections stay listed without the affected details, and GTKSnitch downloads that dataset again. You can also download either dataset manually.

GTKSnitch uses DB-IP’s official HTTPS release pages and verifies the published checksum of each uncompressed database. Before replacing a file, it checks the embedded edition and build month and rejects builds older than the installed copy. Update scheduling uses the embedded build date. DB-IP Lite currently publishes SHA-1 checksums, and publisher authentication relies on HTTPS. [City Lite releases](https://db-ip.com/db/download/ip-to-city-lite) · [ASN Lite releases](https://db-ip.com/db/download/ip-to-asn-lite) · [MMDB metadata](https://maxmind.github.io/MaxMind-DB/#database-metadata)

```sh
uv venv --python /usr/bin/python3 --system-site-packages .venv
uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m tools.install_geoip
.venv/bin/python -m tools.install_geoip --asn
```

For an existing compatible city MMDB, set `GTK_SNITCH_GEOIP_DATABASE` to its path. GTKSnitch leaves custom database files out of automatic updates. Peer addresses are looked up locally, and geographic positions from IP records are approximate. [IP geolocation by DB-IP](https://db-ip.com/db/download/ip-to-city-lite)

Use `GTK_SNITCH_ASN_DATABASE` to point to an existing DB-IP ASN MMDB. Organization and ASN lookups use that local file, so they need no per-address network request. [IP to ASN Lite by DB-IP](https://db-ip.com/db/download/ip-to-asn-lite)

The Appearance menu defaults to System and remembers your choice of System, Light, or Dark. GTK loads the session's GTK 4 theme and local CSS overrides from `~/.config/gtk-4.0/gtk.css` or `$XDG_CONFIG_HOME/gtk-4.0/gtk.css`. The chart and route markers use the same accent, success, and warning roles as the interface. On GTK 4.20 or later, local rules with `@media (prefers-color-scheme: dark)` switch with the desktop appearance while the app is open.

Zoom in past the regional view to see major highways. Closer zoom levels reveal more roads and towns with recorded populations down to 1,000. The road layer is an offline overview with generalized routes and uneven coverage.

## SVG map sources

- **Used in GTKSnitch.** Ebrahim’s [equirectangular coastline SVG](https://commons.wikimedia.org/wiki/File:Equirectangular_projection_world_map_without_borders.svg) matches the atlas’s latitude and longitude projection. The bundled file is unmodified under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). GTKSnitch styles it at render time and adds public-domain country boundaries, lakes, rivers, and zoom-dependent labels from [Natural Earth 5.1.2](https://github.com/nvkelso/natural-earth-vector/tree/v5.1.2/geojson).
- **Wikimedia’s detailed political world SVG.** The [CC0 equirectangular map](https://commons.wikimedia.org/wiki/File:BlankMap-World-Equirectangular.svg) provides country paths and islands. Its boundary artwork is older.
- **amCharts SVG catalog.** The [world map](https://www.amcharts.com/svg-maps/world/) has individually styled country paths under CC BY 4.0. Its standard downloads use Mercator or Equal Earth, which would require reprojecting the atlas markers.

## Close-zoom data

The offline detail database contains generalized, spatially indexed [Natural Earth 1:10m roads, version 5.0.0](https://www.naturalearthdata.com/downloads/10m-cultural-vectors/roads/) and a filtered [GeoNames cities1000 extract](https://download.geonames.org/export/dump/readme.txt) dated November 27, 2026, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The app loads the database when you first zoom in far enough to see roads.

To refresh the database, download and unpack the Natural Earth roads shapefile and download `cities1000.zip` from [GeoNames](https://download.geonames.org/export/dump/). Run the builder with `pyshp` available in the Python environment.

```sh
python tools/build_map_detail.py ne_10m_roads.shp cities1000.zip /tmp/map-detail.sqlite3
```

Replace `gtksnitch/assets/map-detail.sqlite3` with the new file after closing the app.

[Little Snitch UI research and OpenSnitch integration plan](../RESEARCH.md)

[Little Snitch parity backlog](../TODO.md)
