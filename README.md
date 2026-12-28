# cyberzensec.opnsense

Read-only OPNsense firewall status for the Omarchy bar.

Inspired by [mSense](https://github.com/MiaAI-Lab/mSense-opnsense-mac-app) — the
scoped API user, certificate fingerprint pinning, and plain-language overview —
rebuilt as a QML shell plugin. It **only reads**; every change is made in the
real OPNsense web interface, which the popup opens with one click.

## What it shows

- Bar icon: green shield when reachable and gateways are up, warning shield when
  a gateway is down, slashed shield when unreachable, outline when unconfigured.
- Popup (left click): WAN public IP, uptime, CPU, memory, interface count,
  device (ARP) count, rule count, gateway status/delay/loss, and the last few
  live firewall log entries.
- Right click: refresh.

The widget runs no timers while idle. It queries once at startup, refreshes when
the popup opens, and can optionally refresh periodically by setting
`refreshMinutes` (default `0`, disabled) in the widget settings.

## Setup

1. On OPNsense, create a dedicated user (e.g. `omarchy`) under
   **System → Access → Users** and give it only the privileges you need:

   | Data | Privilege |
   | --- | --- |
   | Resources (CPU/memory/uptime) | `Diagnostics: System: Activity`, `Lobby: Dashboard` |
   | Interfaces | `Status: Interfaces` |
   | Gateways | `System: Gateways` |
   | Devices | `Diagnostics: ARP Table` |
   | Rules count | `Firewall: Rules [new]` |
   | Recent log | `Diagnostics: Logs: Firewall: Live View` |

   Add `System: Deny config write` to guarantee the key cannot change anything.
   Privilege names come from OPNsense 26.1 and may differ in other releases; an
   endpoint you lack shows up as missing data, the rest keeps working.

2. Create an API key for that user and download the `key=` / `secret=` file.

3. Pin the firewall certificate and store the key (config is written `0600`):

   ```sh
   cd ~/.config/omarchy/plugins/cyberzensec.opnsense
   FP=$(python3 scripts/opnsense.py fingerprint --url https://192.168.50.1 \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["fingerprint"])')
   # Compare FP with System → Trust → Certificates on the firewall first!
   OPNSENSE_KEY=... OPNSENSE_SECRET=... \
     python3 scripts/opnsense.py setup --url https://192.168.50.1 --fingerprint "$FP"
   ```

   Pass `--key` / `--secret` instead of the environment if you prefer. The
   helper refuses plain HTTP, refuses redirects, and verifies the pinned SHA-256
   fingerprint on every connection. With a real CA instead of pinning, pass
   `--ca-file /path/to/ca.pem`.

4. Put the widget on the bar:

   ```sh
   omarchy bar put cyberzensec.opnsense --section right
   ```

## Security notes

- GET requests only; fixed endpoint paths; 8 s timeout; 256 KB response cap.
- No shell interpolation: the helper is Python, invoked with a fixed argument
  array, and never passes firewall data to a shell.
- Everything from the firewall is treated as untrusted text: displayed with
  `Text.PlainText`, stripped of control characters and `<>`, and length-capped.
- The key and secret live only in `config.json` (`0600`) inside the plugin
  folder, or wherever `OPNSENSE_PLUGIN_CONFIG` points.
