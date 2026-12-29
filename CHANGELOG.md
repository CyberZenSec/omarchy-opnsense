# Changelog

## 1.1.1 — 2026-12-29

- Fix the bar showing "unreachable" after a transient startup failure until the
  popup is clicked: a failed or timed-out refresh now retries automatically with
  15 → 30 → 60 s backoff while the bar is visible and the popup is closed, and
  stops on the first successful response.

## 1.1.0 — 2026-12-28

- Add WAN public IP and live WAN throughput (download/upload) to the popup.
- Add active connection count (pf states / limit).
- Show OPNsense firmware version and highlight an available update.
- Add blocked/passed counts to the recent firewall log section.
- Add optional notifications for gateway down and public IP change
  (`notifyChanges`).
- Refresh status every 3 s (and the log every 6 s) while the popup is open;
  add a **Copy IP** button.
- Security hardening from marketplace review: credentials are no longer accepted
  as command-line arguments (`--key-file`, env, or prompt instead); config is
  written with `mkstemp`/`O_EXCL`/`fsync`/atomic replace and `0600`; API calls
  share a 10 s total refresh deadline with chunked response reads, and the QML
  side kills stuck helpers with watchdogs. Legacy `config.json.tmp` files from
  earlier builds are removed inside a user-owned, non-shared directory (a
  legacy symlink is unlinked without following or touching its target),
  permissive `config.json` modes are tightened to `0600` via fd-based `fchmod`,
  and symlinked config files are refused.
- Map OPNsense `status_translated` so healthy `none` gateways show as online.
- Add vertical bar handling and compact popup width on vertical bars.
- Add MIT `LICENSE`, root `preview.png`, offline unit tests, and a full README
  with setup, privileges, settings, security notes and troubleshooting.
- Remove the stray `close()` binding issue so the popup can reopen after an
  outside click.

## 1.0.0 — 2026-12-27

- Initial bar widget with gateway health, uptime, CPU, memory, interface,
  device and rule counts, gateways, recent firewall log, refresh and open
  buttons.
- Read-only pinned-certificate API helper (`fingerprint`, `setup`, `status`,
  `log`) with 0600 key storage.
