# OPNsense for Omarchy

An [Omarchy](https://omarchy.org/) shell bar plugin that shows your OPNsense
firewall at a glance: health checks for gateways, WAN public IP and live network
traffic throughput, CPU and memory, interface/device/rule counts, and a recent
firewall connection log summary — read over the OPNsense API with a pinned
certificate and a read-only API user.

![OPNsense popup preview](preview.png)

## Features

- **Bar shield at a glance:** green when reachable and gateways are up, warning
  when a gateway is down, slashed when unreachable, outline when not configured.
  Icon-only label works on horizontal and vertical bars.
- **Popup card (left click):**
  - **Public IP** of the WAN interface.
  - **WAN traffic** download/upload rate, computed between refreshes.
  - **Uptime**, **CPU**, **memory**, **interfaces up/total**, **devices** (ARP),
    **rules** and active **connections** (pf states / limit) count.
  - **Firmware** version, with the available update highlighted when OPNsense
    reports a newer release (`product_version` → `product_latest`).
  - **Gateways** with status, delay and loss, mapped from OPNsense's
    `status_translated` so healthy `none` gateways show as online.
  - **Recent firewall log** with blocked/passed counts and the latest entries
    (sanitized and rendered as plain text).
  - **Refresh**, **Copy IP** and **Open OPNsense** buttons; right click on the
    shield also refreshes.
- **Live while open:** the popup refreshes status every 3 seconds and the log
  every 6 seconds while it is open, so WAN throughput and block/pass counts stay
  current.
- **Quiet while closed:** no periodic timers while the popup is closed; queries
  once at startup and again when the popup opens. If a refresh fails or times
  out (firewall booting, VPN not up yet), it retries automatically with
  15 → 30 → 60 s backoff until the first good response. Optional periodic
  refresh (`refreshMinutes`).
- **Optional change alerts:** notification when a gateway drops or the public
  IP changes (`notifyChanges`), only while the plugin is refreshing.
- **Read-only by design:** the helper only sends GET requests to fixed API
  paths. Every change is made in the real OPNsense web GUI, opened in one click.
- **Native Omarchy look & i18n:** follows theme colors, fonts, spacing, corner
  radius, motion preferences, locale number formatting, vertical bars and RTL
  mirroring through `qs.Commons`/`qs.Ui` components.

Inspired by [mSense](https://github.com/MiaAI-Lab/mSense-opnsense-mac-app): a
scoped API user, certificate fingerprint pinning, and a plain-language overview,
rebuilt as a QML shell plugin.

## Requirements

- Omarchy 4.5 / 4.6+ (Quickshell shell).
- OPNsense 25.7 or newer (tested on 26.7). API privilege names below are from
  26.x and may differ on other releases.
- `python3` on `PATH` (ships with Omarchy).

## Install

```bash
omarchy plugin add https://github.com/CyberZenSec/omarchy-opnsense.git --enable
```

Or place it in the right section explicitly:

```bash
omarchy plugin add https://github.com/CyberZenSec/omarchy-opnsense.git
omarchy bar put cyberzensec.opnsense --section right
```

## Setup

1. On OPNsense, create a dedicated user (e.g. `omarchy`) under
   **System → Access → Users** and give it only the privileges you need:

   | Data | Privilege |
   | --- | --- |
   | Resources (CPU/memory/uptime) | `Diagnostics: System: Activity`, `Lobby: Dashboard` |
   | System name | `Lobby: Dashboard` |
   | Interfaces, WAN IP and counters | `Status: Interfaces` |
   | Gateways | `System: Gateways` |
   | Devices | `Diagnostics: ARP Table` |
   | Rules count | `Firewall: Rules [new]` |
   | Active connections (pf states) | `Diagnostics: Firewall: Statistics` (or equivalent firewall stats privilege) |
   | Firmware version / update | `System: Firmware` |
   | Recent log | `Diagnostics: Logs: Firewall: Live View` |

   Add `System: Deny config write` to guarantee the key cannot change anything.
   An endpoint you lack shows up as missing data; the rest keeps working.

2. Create an API key for that user and download the `key=` / `secret=` file.

3. Pin the firewall certificate and store the key (`config.json` is written
   `0600` inside the plugin folder):

   ```sh
   cd ~/.config/omarchy/plugins/cyberzensec.opnsense
   FP=$(python3 scripts/opnsense.py fingerprint --url https://192.168.50.1 \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["fingerprint"])')
   # Compare FP with System → Trust → Certificates on the firewall first!
   python3 scripts/opnsense.py setup --url https://192.168.50.1 --fingerprint "$FP" \
     --key-file ~/Downloads/opnsense_api_key.txt
   ```

   `--key-file` takes the `key=` / `secret=` file OPNsense downloads (or `-` for
   stdin). Without it, `setup` reads `OPNSENSE_KEY` / `OPNSENSE_SECRET` or prompts
   interactively. Secrets are never accepted as command-line arguments; delete the
   key file afterwards. The helper refuses plain HTTP, refuses redirects, and
   verifies the pinned SHA-256 fingerprint on every connection. With a real CA
   instead of pinning, pass `--ca-file /path/to/ca.pem`. Set
   `OPNSENSE_PLUGIN_CONFIG` to keep the config somewhere else.

4. Put the widget on the bar if it is not there yet:

   ```sh
   omarchy bar put cyberzensec.opnsense --section right
   ```

## Configuration

All options can be customized per widget via `omarchy bar set`:

| Option | Default | Description |
| --- | --- | --- |
| `refreshMinutes` | `0` | Periodic refresh interval in minutes (`0` disables; max `1440`). Off by default to keep the widget quiet. |
| `notifyChanges` | `false` | Send a notification when a gateway drops or the WAN public IP changes. Only evaluated on refreshes. |

Examples:

```bash
omarchy bar set cyberzensec.opnsense refreshMinutes 15 --json
omarchy bar set cyberzensec.opnsense notifyChanges true --json
```

## Update / Remove

```bash
omarchy plugin update cyberzensec.opnsense
omarchy plugin remove cyberzensec.opnsense
```

Remove the API key in OPNsense too if you stop using the plugin.

## Security notes

- GET requests only; fixed endpoint paths; 256 KB response cap; a 10 s total
  refresh deadline (5 s per request) with a 15 s QML watchdog that kills a stuck
  helper so a slow firewall cannot block later refreshes.
- Credentials are never passed on the command line: `setup` reads them from
  `--key-file`, `OPNSENSE_KEY` / `OPNSENSE_SECRET`, or an interactive prompt. The
  config is written through `mkstemp` in the target directory (`O_EXCL`, mode
  `0600`, `fsync`, atomic `os.replace`), never a predictable temp path. The old
  `config.json.tmp` path left by early builds is removed on load/setup through a
  pinned directory fd, and only in a directory owned by the user with no
  group/other write bits. A legacy symlink is unlinked without following it —
  its target is never opened, modified or removed, since the plugin cannot
  prove the target belongs to it. If you used an early build with a symlinked
  `config.json.tmp`, check that target yourself after upgrading. An existing
  regular `config.json` with group/other permissions is tightened to `0600` via
  `fchmod` on an `O_NOFOLLOW` descriptor, and a symlinked `config.json` is
  refused.
- No shell interpolation: the helper is Python, invoked with a fixed argument
  array, and never passes firewall data to a shell. Notifications are built
  from strictly sanitized plain characters only.
- Everything from the firewall is treated as untrusted text: displayed with
  `Text.PlainText`, stripped of control characters and `<>`, and length-capped.
- The key and secret live only in `config.json` (`0600`) inside the plugin
  folder, or wherever `OPNSENSE_PLUGIN_CONFIG` points. The plugin has no
  accounts, analytics or servers of its own.
- No download-and-execute installers, no sudoers rules, no systemd units, no privilege escalation.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| "Not configured" shield | Run the `setup` command above, then right-click the shield. |
| "Unreachable" | The machine cannot reach the firewall URL. Check VPN/LAN and the address. |
| "Access denied" / missing fields | Add the missing privilege from the table above. |
| "certificate fingerprint mismatch" | The firewall certificate changed. Re-run `fingerprint`, verify it in OPNsense, and `setup` again. |
| Gateway shows down | Check Status → Gateways in OPNsense and that `dpinger` is running. |
| Popup shows stale data | Right-click the shield to refresh, or set `refreshMinutes`. |

Test the saved connection from a terminal:

```sh
python3 ~/.config/omarchy/plugins/cyberzensec.opnsense/scripts/opnsense.py status
```

## Development

```sh
python3 -m unittest discover -s tests -v   # offline parser and URL tests
omarchy plugin validate .
omarchy agent look plugin .                 # render the bar widget preview
```

Files:

| Path | Contents |
| --- | --- |
| `BarWidget.qml` | Bar icon, popup card, state and notification logic |
| `scripts/opnsense.py` | Pinned-certificate read-only API helper (`fingerprint`, `setup`, `status`, `log`) |
| `i18n/en.json` | English strings |
| `tests/test_opnsense.py` | Offline unit tests for parsers and URL validation |
| `preview.png` | Marketplace preview image |

## License

MIT © CyberZenSec. Not affiliated with or endorsed by OPNsense or Deciso B.V.
