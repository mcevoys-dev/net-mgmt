"""
Configuration for the network dashboard.

Settings come from a YAML file (config.yaml next to app.py by default, or the
path in --config / $NETDASH_CONFIG). Anything left out falls back to DEFAULTS
below, so a config only needs the integrations you actually use.

Credential files are never inlined in the config: each integration names a
file, resolved relative to `secrets_dir`.
"""
import copy
import ipaddress
import os
from pathlib import Path

import yaml

APP_DIR = Path(__file__).resolve().parent

DEFAULTS = {
    "site": {
        "name": "Home Network",
        "timezone": "UTC",
        "lan_subnets": ["192.168.1.0/24"],
    },
    "server": {"host": "0.0.0.0", "port": 5000},
    "poll_interval": 60,
    "secrets_dir": ".",
    "data_dir": ".",
    "mist": {
        "enabled": False,
        "api_base": "https://api.mist.com/api/v1",
        "portal": "https://manage.mist.com/admin",
        "org_id": "",
        "site_id": "",
        "site_name": "",
        "token_file": "mist_token.txt",
        "switches": True,       # also read switches Mist manages
    },
    "central": {
        "enabled": False,
        "api_base": "",
        "site": "",
        "token_file": "central_token.json",
        "switch_poll_seconds": 300,
    },
    "opnsense": {
        "enabled": False,
        "url": "https://192.168.1.1",
        "key_file": "opnsense_apikey.txt",
        "verify_tls": False,
        "wans": [],
        "top_interfaces": ["lan"],
        "firewall_log_lines": 1000,
        "ignore_services": [],
    },
    "arp_scan": {"enabled": True, "interval": 300, "interface": ""},
    "proxmox": {
        "enabled": False,
        "hosts": [],
        "token_file": "proxmox_token.txt",
        "verify_tls": False,
        "backup_max_age_hours": 26,
        "storage_warn_pct": 85,
    },
    "pbs": {
        "enabled": False,
        "url": "",
        "token_file": "pbs_token.txt",
        "verify_tls": False,
        "storage_warn_pct": 85,
        "gc_max_age_days": 8,
        "full_warn_days": 90,
    },
    "synology": {
        "enabled": False,
        "url": "",
        "credentials_file": "synology_credentials.txt",
        "verify_tls": False,
        "volume_warn_pct": 85,
        "disk_temp_warn": 55,
    },
    "services": {
        "enabled": False,
        "interval": 300,
        "timeout": 10,
        "cert_warn_days": 21,
        "slow_ms": 3000,
        "sites": [],
        "ports": [],
    },
    "mail": {
        "enabled": False,
        "stalwart_url": "",
        "listmonk_url": "",
        "listmonk_credentials_file": "listmonk_credentials.txt",
        "watch_lists": [],
        "max_gap_hours": 60,
    },
    "ntopng": {
        "enabled": False,
        "url": "http://localhost:3000",
        "public_url": "",
        "token_file": "ntopng_token.txt",
    },
    "home_assistant": {
        "enabled": False,
        "url": "http://homeassistant.local:8123",
        "token_file": "ha_token.txt",
    },
    "assistant": {
        "enabled": False,
        "key_file": "anthropic_key.txt",
        "model": "claude-opus-5-5",
        "max_tokens": 16000,
    },
    "inventory": {
        "extra_infrastructure_macs": [],
        "self_mac": "",
        "switch_uplinks": {},
        "quiet_switches": [],
    },
    "links": [],
    "admin": {"password_file": "admin_password", "session_minutes": 15},
}

WAN_DEFAULTS = {"gateway": "", "interface": "", "name": "", "type": "primary",
                "icon": "globe", "ha_slug": ""}
LINK_DEFAULTS = {"name": "", "url": "", "icon": "ext"}
SITE_DEFAULTS = {"name": "", "url": "", "group": "", "expect_status": None, "contains": "", "verify_tls": True}
PORT_DEFAULTS = {"name": "", "host": "", "port": 0, "tls": "none", "sni": "", "group": ""}
ICONS = {"fiber", "cell", "globe"}
LINK_ICONS = {"fw", "cloud", "flow", "ext", "globe", "switch", "ap"}


class ConfigError(Exception):
    pass


def _merge(base, over, path=""):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        where = f"{path}{k}"
        if k not in base:
            raise ConfigError(f"unknown setting '{where}'")
        if isinstance(base[k], dict) and base[k] and not isinstance(v, dict):
            raise ConfigError(f"'{where}' should be a section (key: value pairs)")
        if isinstance(base[k], dict) and base[k]:
            out[k] = _merge(base[k], v, where + ".")
        else:
            out[k] = v
    return out


class Section(dict):
    """dict with attribute access, so code can say CFG.mist.api_base."""
    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k) from None


def _wrap(v):
    if isinstance(v, dict):
        return Section({k: _wrap(x) for k, x in v.items()})
    if isinstance(v, list):
        return [_wrap(x) for x in v]
    return v


def _slug(s):
    return "".join(c if c.isalnum() else "_" for c in s.lower()).strip("_") or "wan"


def load(path=None):
    path = Path(path or os.environ.get("NETDASH_CONFIG") or APP_DIR / "config.yaml")
    raw = {}
    if path.exists():
        try:
            raw = yaml.safe_load(path.read_text()) or {}
        except yaml.YAMLError as e:
            raise ConfigError(f"{path}: not valid YAML ({e})") from None
        if not isinstance(raw, dict):
            raise ConfigError(f"{path}: expected key: value settings at the top level")
    cfg = _merge(DEFAULTS, raw)

    base = path.parent if path.exists() else APP_DIR
    cfg["config_path"] = str(path) if path.exists() else ""
    cfg["secrets_dir"] = str((base / cfg["secrets_dir"]).resolve())
    cfg["data_dir"] = str((base / cfg["data_dir"]).resolve())

    if isinstance(cfg["site"]["lan_subnets"], str):
        cfg["site"]["lan_subnets"] = [cfg["site"]["lan_subnets"]]
    try:
        cfg["site"]["lan_subnets"] = [str(ipaddress.ip_network(n, strict=False))
                                      for n in cfg["site"]["lan_subnets"]]
    except (ValueError, TypeError) as e:
        raise ConfigError(f"site.lan_subnets: {e}") from None

    wans = []
    for i, w in enumerate(cfg["opnsense"]["wans"] or []):
        if not isinstance(w, dict):
            raise ConfigError(f"opnsense.wans[{i}] should be a section")
        unknown = set(w) - set(WAN_DEFAULTS)
        if unknown:
            raise ConfigError(f"opnsense.wans[{i}]: unknown setting(s) {', '.join(sorted(unknown))}")
        w = {**WAN_DEFAULTS, **w}
        if not w["gateway"] and not w["interface"]:
            raise ConfigError(f"opnsense.wans[{i}] needs a gateway or an interface")
        if w["icon"] not in ICONS:
            raise ConfigError(f"opnsense.wans[{i}].icon must be one of {', '.join(sorted(ICONS))}")
        if w["type"] not in ("primary", "backup"):
            raise ConfigError(f"opnsense.wans[{i}].type must be primary or backup")
        w["name"] = w["name"] or w["gateway"].replace("_GW", "").replace("_gw", "") or w["interface"]
        w["ha_slug"] = w["ha_slug"] or _slug(w["name"])
        wans.append(w)
    cfg["opnsense"]["wans"] = wans
    ign = cfg["opnsense"]["ignore_services"]
    if isinstance(ign, str):
        ign = [ign]
    if not isinstance(ign, list) or not all(isinstance(x, str) for x in ign):
        raise ConfigError("opnsense.ignore_services should be a list of service names")
    cfg["opnsense"]["ignore_services"] = ign

    links = []
    for i, ln in enumerate(cfg["links"] or []):
        ln = {**LINK_DEFAULTS, **(ln or {})}
        if not ln["name"] or not ln["url"]:
            raise ConfigError(f"links[{i}] needs a name and a url")
        if ln["icon"] not in LINK_ICONS:
            ln["icon"] = "ext"
        links.append(ln)
    cfg["links"] = links

    inv = cfg["inventory"]
    inv["extra_infrastructure_macs"] = [m.lower() for m in inv["extra_infrastructure_macs"] or []]
    inv["self_mac"] = (inv["self_mac"] or "").lower()
    inv["switch_uplinks"] = {str(k).lower(): str(v) for k, v in (inv["switch_uplinks"] or {}).items()}
    inv["quiet_switches"] = [str(s).lower() for s in inv["quiet_switches"] or []]

    if cfg["proxmox"]["enabled"] and not cfg["proxmox"]["hosts"]:
        raise ConfigError("proxmox.hosts is required when Proxmox is enabled "
                          "(one or more node addresses, e.g. https://192.168.1.20:8006)")
    if isinstance(cfg["proxmox"]["hosts"], str):
        cfg["proxmox"]["hosts"] = [cfg["proxmox"]["hosts"]]

    for section, key, example in (("pbs", "url", "https://192.168.1.50:8007"),
                                  ("synology", "url", "https://192.168.1.60:5001")):
        if cfg[section]["enabled"] and not cfg[section][key]:
            raise ConfigError(f"{section}.{key} is required when {section} is enabled (e.g. {example})")
    if cfg["mail"]["enabled"] and not (cfg["mail"]["stalwart_url"] or cfg["mail"]["listmonk_url"]):
        raise ConfigError("mail needs stalwart_url, listmonk_url or both when enabled")
    if isinstance(cfg["mail"]["watch_lists"], str):
        cfg["mail"]["watch_lists"] = [cfg["mail"]["watch_lists"]]

    svc = cfg["services"]
    sites, ports = [], []
    for i, s in enumerate(svc["sites"] or []):
        if isinstance(s, str):
            s = {"url": s}
        s = {**SITE_DEFAULTS, **(s or {})}
        unknown = set(s) - set(SITE_DEFAULTS)
        if unknown:
            raise ConfigError(f"services.sites[{i}]: unknown setting(s) {', '.join(sorted(unknown))}")
        if not str(s["url"]).startswith(("http://", "https://")):
            raise ConfigError(f"services.sites[{i}] needs a url starting with http:// or https://")
        s["name"] = s["name"] or s["url"].split("://", 1)[1].rstrip("/")
        sites.append(s)
    for i, p in enumerate(svc["ports"] or []):
        p = {**PORT_DEFAULTS, **(p or {})}
        unknown = set(p) - set(PORT_DEFAULTS)
        if unknown:
            raise ConfigError(f"services.ports[{i}]: unknown setting(s) {', '.join(sorted(unknown))}")
        if not p["host"] or not p["port"]:
            raise ConfigError(f"services.ports[{i}] needs a host and a port")
        if str(p["tls"]).lower() not in ("none", "tls", "starttls"):
            raise ConfigError(f"services.ports[{i}].tls must be none, tls or starttls")
        p["name"] = p["name"] or f"{p['host']}:{p['port']}"
        ports.append(p)
    names = [x["name"] for x in sites + ports]
    dup = {n for n in names if names.count(n) > 1}
    if dup:
        raise ConfigError(f"services: duplicate check name(s) {', '.join(sorted(dup))}")
    svc["sites"], svc["ports"] = sites, ports

    for section in ("central",):
        if cfg[section]["enabled"] and not cfg[section]["api_base"]:
            raise ConfigError("central.api_base is required when Central is enabled "
                              "(your API gateway URL, shown in Central under API Gateway)")
    return _wrap(cfg)


def secret_path(cfg, name):
    p = Path(name)
    return p if p.is_absolute() else Path(cfg.secrets_dir) / p


def data_path(cfg, name):
    return Path(cfg.data_dir) / name
