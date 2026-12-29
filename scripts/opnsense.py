#!/usr/bin/env python3
"""Read-only OPNsense API helper for the cyberzensec.opnsense Omarchy plugin.

Commands:
  fingerprint --url URL
  setup --url URL --key KEY --secret SECRET --fingerprint HEX [--ca-file PATH]
  status
  log

The API key is sent with HTTP Basic auth. GET requests only. No redirects.
TLS requires either a pinned SHA-256 certificate fingerprint (default) or a
CA file; plain HTTP is refused.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import sys
import urllib.parse

MAX_RESPONSE = 256 * 1024
TIMEOUT = 8
PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG = os.path.join(PLUGIN_DIR, "config.json")


def fail(code):
    print(json.dumps({"ok": False, "error": code}))
    sys.exit(0)


def config_path():
    return os.environ.get("OPNSENSE_PLUGIN_CONFIG") or DEFAULT_CONFIG


def clean_url(raw):
    raw = str(raw or "").strip()
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("url must be https://host[:port]")
    if parts.username or parts.password:
        raise ValueError("url must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("url must not contain a query or fragment")
    return urllib.parse.urlunsplit(
        ("https", parts.netloc, parts.path.rstrip("/"), "", "")
    )


def load_config():
    path = config_path()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        return None, path
    except Exception:
        return None, path
    if not isinstance(cfg, dict):
        return None, path
    return cfg, path


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, timeout, pin=None, ca_file=None):
        super().__init__(host, port, timeout=timeout)
        self._pin = pin
        self._ca_file = ca_file

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if self._ca_file:
            ctx.load_verify_locations(self._ca_file)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ssock = ctx.wrap_socket(sock, server_hostname=self.host)
        if self._pin:
            der = ssock.getpeercert(binary_form=True)
            got = hashlib.sha256(der).hexdigest()
            want = self._pin.replace(":", "").strip().lower()
            if not hmac.compare_digest(got, want):
                ssock.close()
                raise ssl.SSLError("certificate fingerprint mismatch")
        self.sock = ssock


def api_get(cfg, path):
    url = clean_url(cfg.get("url"))
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    port = parts.port or 443
    base_path = parts.path.rstrip("/")
    pin = str(cfg.get("pinned_sha256") or "").strip()
    ca_file = str(cfg.get("ca_file") or "").strip()
    if not pin and not ca_file:
        raise ssl.SSLError("no pinned_sha256 or ca_file configured")
    if not ca_file and len(pin.replace(":", "")) != 64:
        raise ssl.SSLError("pinned_sha256 must be a 64-character hex digest")

    key = str(cfg.get("key") or "")
    secret = str(cfg.get("secret") or "")
    if not key or not secret:
        raise ValueError("missing api key or secret")

    conn = PinnedHTTPSConnection(
        host, port, TIMEOUT, pin=pin or None, ca_file=ca_file or None
    )
    try:
        token = base64.b64encode((key + ":" + secret).encode("utf-8")).decode("ascii")
        conn.request(
            "GET",
            base_path + path,
            headers={
                "Authorization": "Basic " + token,
                "Accept": "application/json",
                "User-Agent": "omarchy-opnsense-plugin/1.0",
            },
        )
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise ValueError("response too large")
        if resp.status != 200:
            raise RuntimeError("http %d" % resp.status)
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except Exception:
            raise ValueError("invalid json")
    finally:
        conn.close()


def num(val):
    try:
        f = float(val)
    except Exception:
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return f


def pct(val):
    v = num(val)
    if v is None:
        return None
    return max(0.0, min(100.0, round(v, 1)))


def as_list(obj, keys):
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for k in keys:
            if isinstance(obj.get(k), list):
                return obj[k]
    return []


def parse_resources(obj):
    out = {"uptime": None, "cpu_pct": None, "mem_pct": None}
    if not isinstance(obj, dict):
        return out
    for k in ("uptime", "system_time", "systemTime"):
        if isinstance(obj.get(k), str) and obj[k].strip():
            out["uptime"] = obj[k].strip()[:64]
            break
    cpu = obj.get("cpu")
    if isinstance(cpu, dict):
        out["cpu_pct"] = pct(cpu.get("percent"))
        if out["cpu_pct"] is None:
            keys = ("user", "nice", "sys", "intr", "idle")
            if all(k in cpu for k in keys):
                total = sum(num(cpu.get(k)) or 0 for k in keys)
                idle = num(cpu.get("idle")) or 0
                if total > 0:
                    out["cpu_pct"] = pct(100.0 * (total - idle) / total)
    mem = obj.get("memory")
    if isinstance(mem, dict):
        out["mem_pct"] = pct(mem.get("percent"))
        if out["mem_pct"] is None:
            used = num(mem.get("used"))
            total = num(mem.get("total"))
            if used is not None and total and total > 0:
                out["mem_pct"] = pct(100.0 * used / total)
    return out


def parse_activity(obj):
    out = {"uptime": None, "cpu_pct": None}
    if not isinstance(obj, dict) or not isinstance(obj.get("headers"), list):
        return out
    for line in obj["headers"][:6]:
        if not isinstance(line, str):
            continue
        if out["uptime"] is None:
            m = re.search(r"\bup\s+([0-9]+(?::[0-9]+)?(?:\+[0-9:]+)?)", line)
            if m:
                out["uptime"] = m.group(1)[:32]
        if out["cpu_pct"] is None:
            m = re.search(
                r"CPU:\s*([0-9.]+)%\s*user,\s*([0-9.]+)%\s*nice,\s*([0-9.]+)%\s*system,\s*([0-9.]+)%\s*interrupt,\s*([0-9.]+)%\s*idle",
                line,
            )
            if m:
                idle = num(m.group(5))
                if idle is not None:
                    out["cpu_pct"] = pct(100.0 - idle)
    return out


def parse_interfaces(obj):
    rows = as_list(obj, ("rows", "items", "interfaces"))
    if not rows and isinstance(obj, dict):
        rows = [v for v in obj.values() if isinstance(v, dict)]
    up = 0
    total = 0
    wan_ip = ""
    for r in rows:
        if not isinstance(r, dict):
            continue
        ident = str(r.get("identifier") or "").strip().lower()
        descr = str(r.get("description") or "").strip().upper()
        is_wan = ident == "wan" or (not ident and descr == "WAN")
        if is_wan and not wan_ip:
            addrs = r.get("ipv4")
            if isinstance(addrs, list):
                for entry in addrs:
                    if isinstance(entry, dict):
                        ip = entry.get("ipaddr")
                        if isinstance(ip, str) and ip.strip():
                            wan_ip = re.sub(
                                r"[^0-9a-fA-F:.]", "", ip.strip().split("/")[0]
                            )[:45]
                            break
        name = r.get("name") or r.get("identifier") or r.get("if")
        if name is None and "up" not in r and "status" not in r:
            continue
        total += 1
        st = r.get("up")
        if st is True or str(st).lower() in ("1", "true", "up"):
            up += 1
        elif isinstance(r.get("status"), str) and r["status"].strip().lower() == "up":
            up += 1
    return up, total, wan_ip


def parse_wan_stats(obj, wan_ip):
    out = {"rx": None, "tx": None}
    if not isinstance(obj, dict):
        return out
    stats = obj.get("statistics")
    if not isinstance(stats, dict):
        stats = obj
    chosen = None
    for key, entry in stats.items():
        if not isinstance(entry, dict):
            continue
        k = str(key)
        addr = str(entry.get("address") or "")
        if (wan_ip and addr == wan_ip) or (wan_ip and wan_ip in k) or "[WAN]" in k:
            chosen = entry
            if addr == wan_ip:
                break
    if chosen is None:
        return out
    rx = num(chosen.get("received-bytes"))
    tx = num(chosen.get("sent-bytes"))
    if rx is not None and rx >= 0:
        out["rx"] = int(rx)
    if tx is not None and tx >= 0:
        out["tx"] = int(tx)
    return out


def parse_pf_states(obj):
    out = {"current": None, "limit": None}
    if not isinstance(obj, dict):
        return out
    cur = num(obj.get("current"))
    lim = num(obj.get("limit"))
    if cur is not None and cur >= 0:
        out["current"] = int(cur)
    if lim is not None and lim >= 0:
        out["limit"] = int(lim)
    return out


def parse_gateways(obj):
    rows = as_list(obj, ("items", "rows", "gateways"))
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        name = r.get("name") or r.get("gateway") or r.get("descr")
        if not isinstance(name, str) or not name.strip():
            continue
        status = r.get("status")
        if not isinstance(status, str) or not status.strip():
            status = "up" if r.get("up") is True else "unknown"
        translated = r.get("status_translated")
        if (
            status.strip().lower() in ("none", "unknown")
            and isinstance(translated, str)
            and translated.strip()
        ):
            status = translated
        delay = r.get("delay")
        loss = r.get("loss")
        out.append(
            {
                "name": name.strip()[:40],
                "status": status.strip().lower()[:12],
                "delay": (str(delay).strip()[:16] if delay is not None else ""),
                "loss": (str(loss).strip()[:16] if loss is not None else ""),
            }
        )
        if len(out) >= 12:
            break
    return out


def parse_devices(obj):
    rows = as_list(obj, ("rows", "items", "arp"))
    if rows:
        return len(rows)
    if isinstance(obj, dict):
        return sum(1 for v in obj.values() if isinstance(v, dict))
    return None


def parse_rules(obj):
    if isinstance(obj, dict):
        t = obj.get("total")
        n = num(t)
        if n is not None and n >= 0:
            return int(n)
        rows = as_list(obj, ("rows", "items", "rules"))
        if rows:
            return len(rows)
    if isinstance(obj, list):
        return len(obj)
    return None


def sanitize_text(raw, limit):
    s = str(raw if raw is not None else "")
    s = "".join(ch for ch in s if ch >= " " and ch not in "<>")
    s = " ".join(s.split())
    return s[:limit]


def parse_log(obj):
    if isinstance(obj, list):
        rows = obj
    else:
        rows = as_list(obj, ("rows", "items", "log"))
    lines = []
    for r in rows[:8]:
        if not isinstance(r, dict):
            continue
        lines.append(
            {
                "action": sanitize_text(r.get("action"), 12).lower(),
                "iface": sanitize_text(r.get("interface") or r.get("if"), 16),
                "src": sanitize_text(r.get("src") or r.get("source"), 48),
                "dst": sanitize_text(r.get("dst") or r.get("destination"), 48),
                "port": sanitize_text(
                    r.get("dst_port") or r.get("dstport") or r.get("port"), 8
                ),
                "label": sanitize_text(r.get("label") or r.get("descr"), 48),
                "time": sanitize_text(
                    r.get("__timestamp__") or r.get("time") or r.get("timestamp"), 32
                ),
            }
        )
    return lines


def cmd_fingerprint(args):
    try:
        url = clean_url(args.url)
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = parts.port or 443
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        digest = hashlib.sha256(der).hexdigest()
        print(json.dumps({"ok": True, "fingerprint": digest, "url": url}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": sanitize_text(str(exc), 120)}))
        sys.exit(1)


def cmd_setup(args):
    try:
        url = clean_url(args.url)
        key = (args.key or os.environ.get("OPNSENSE_KEY") or "").strip()
        secret = (args.secret or os.environ.get("OPNSENSE_SECRET") or "").strip()
        if not key or not secret:
            raise ValueError("key and secret are required")
        pin = (args.fingerprint or "").replace(":", "").strip().lower()
        ca_file = (args.ca_file or "").strip()
        if not pin and not ca_file:
            raise ValueError("provide --fingerprint or --ca-file")
        if pin and len(pin) != 64:
            raise ValueError("fingerprint must be a 64-character sha256 hex digest")
        if ca_file and not os.path.isfile(ca_file):
            raise ValueError("ca file not found")
        cfg = {"url": url, "key": key, "secret": secret}
        if pin:
            cfg["pinned_sha256"] = pin
        if ca_file:
            cfg["ca_file"] = ca_file
        path = config_path()
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        print(json.dumps({"ok": True, "config": path}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": sanitize_text(str(exc), 120)}))
        sys.exit(1)


def cmd_status(_args):
    cfg, path = load_config()
    if not cfg:
        print(json.dumps({"ok": False, "error": "not_configured", "config": path}))
        return
    try:
        url = clean_url(cfg.get("url"))
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "bad_config",
                    "detail": sanitize_text(str(exc), 80),
                }
            )
        )
        return

    errors = []
    result = {
        "ok": True,
        "url": url,
        "host": urllib.parse.urlsplit(url).hostname or "",
        "wan_ip": "",
        "wan_rx": -1,
        "wan_tx": -1,
        "uptime": "",
        "cpu_pct": -1,
        "mem_pct": -1,
        "gateways": [],
        "ifaces_up": 0,
        "ifaces_total": 0,
        "devices": -1,
        "rules": -1,
        "states": -1,
        "states_limit": -1,
    }

    def fetch(name, path):
        try:
            return api_get(cfg, path)
        except Exception as exc:
            errors.append(name + ": " + sanitize_text(str(exc), 60))
            return None

    obj = fetch("resources", "/api/diagnostics/system/system_resources")
    if obj is not None:
        r = parse_resources(obj)
        if r["uptime"]:
            result["uptime"] = r["uptime"]
        if r["cpu_pct"] is not None:
            result["cpu_pct"] = r["cpu_pct"]
        if r["mem_pct"] is not None:
            result["mem_pct"] = r["mem_pct"]

    obj = fetch("activity", "/api/diagnostics/activity/getActivity")
    if obj is not None:
        r = parse_activity(obj)
        if r["uptime"]:
            result["uptime"] = r["uptime"]
        if r["cpu_pct"] is not None:
            result["cpu_pct"] = r["cpu_pct"]

    obj = fetch("system", "/api/diagnostics/system/system_information")
    if obj is not None and isinstance(obj, dict):
        name = obj.get("name")
        if isinstance(name, str) and name.strip():
            result["host"] = sanitize_text(name, 48)

    obj = fetch("interfaces", "/api/interfaces/overview/interfacesInfo")
    if obj is not None:
        up, total, wan_ip = parse_interfaces(obj)
        result["ifaces_up"] = up
        result["ifaces_total"] = total
        result["wan_ip"] = wan_ip

    obj = fetch("statistics", "/api/diagnostics/interface/getInterfaceStatistics")
    if obj is not None:
        st = parse_wan_stats(obj, result["wan_ip"])
        if st["rx"] is not None:
            result["wan_rx"] = st["rx"]
        if st["tx"] is not None:
            result["wan_tx"] = st["tx"]

    obj = fetch("gateways", "/api/routes/gateway/status")
    if obj is not None:
        result["gateways"] = parse_gateways(obj)

    obj = fetch("arp", "/api/diagnostics/interface/getArp")
    if obj is not None:
        n = parse_devices(obj)
        if n is not None:
            result["devices"] = n

    obj = fetch("rules", "/api/firewall/filter/searchRule")
    if obj is not None:
        n = parse_rules(obj)
        if n is not None:
            result["rules"] = n

    obj = fetch("states", "/api/diagnostics/firewall/pf_states")
    if obj is not None:
        st = parse_pf_states(obj)
        if st["current"] is not None:
            result["states"] = st["current"]
        if st["limit"] is not None:
            result["states_limit"] = st["limit"]

    got_any = (
        result["uptime"] != ""
        or result["wan_ip"] != ""
        or result["cpu_pct"] >= 0
        or result["mem_pct"] >= 0
        or result["ifaces_total"] > 0
        or result["devices"] >= 0
        or result["rules"] >= 0
        or result["states"] >= 0
        or len(result["gateways"]) > 0
    )
    if not got_any and errors:
        result["ok"] = False
        result["error"] = errors[0]
    result["errors"] = errors[:8]
    print(json.dumps(result))


def cmd_log(_args):
    cfg, path = load_config()
    if not cfg:
        print(json.dumps({"ok": False, "error": "not_configured"}))
        return
    try:
        obj = api_get(cfg, "/api/diagnostics/firewall/log?limit=50")
        rows = obj if isinstance(obj, list) else as_list(obj, ("rows", "items", "log"))
        blocked = 0
        passed = 0
        for r in rows[:50]:
            if not isinstance(r, dict):
                continue
            action = str(r.get("action") or "").strip().lower()
            if action in ("block", "reject"):
                blocked += 1
            elif action == "pass":
                passed += 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "lines": parse_log(obj),
                    "blocked": blocked,
                    "passed": passed,
                }
            )
        )
    except Exception as exc:
        print(
            json.dumps({"ok": False, "error": sanitize_text(str(exc), 80), "lines": []})
        )


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")

    p_fp = sub.add_parser("fingerprint")
    p_fp.add_argument("--url", required=True)
    p_fp.set_defaults(func=cmd_fingerprint)

    p_setup = sub.add_parser("setup")
    p_setup.add_argument("--url", required=True)
    p_setup.add_argument("--key", default="")
    p_setup.add_argument("--secret", default="")
    p_setup.add_argument("--fingerprint", default="")
    p_setup.add_argument("--ca-file", default="")
    p_setup.set_defaults(func=cmd_setup)

    p_status = sub.add_parser("status")
    p_status.set_defaults(func=cmd_status)

    p_log = sub.add_parser("log")
    p_log.set_defaults(func=cmd_log)

    args = parser.parse_args()
    if not getattr(args, "func", None):
        parser.print_help()
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
