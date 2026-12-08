"""Switches managed by Juniper Mist, reshaped to look like Aruba Central's data.

The dashboard was built on Central's switch and wired-client records. Rather
than teach every page a second format, this module reads Mist's switch stats,
port stats and wired clients and returns records with Central's field names,
so a switch shows up the same way whichever cloud manages it. Each record
carries ``source: "mist"``.

Mist endpoints used (all read-only, the same token as the Wi-Fi data):
  GET /sites/{site}/stats/devices?type=switch
  GET /sites/{site}/stats/ports/search
  GET /sites/{site}/wired_clients/search
"""

import time


def _mac_colons(mac):
    m = (mac or "").replace(":", "").replace("-", "").lower()
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else (mac or "")


def _plain(mac):
    return (mac or "").replace(":", "").replace("-", "").lower()


def _first(v):
    """Mist wired-client fields are often lists (one entry per sighting)."""
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _search(get, path, params=None, page=1000, max_pages=20):
    """Mist *search* endpoints page with a 'next' link; follow it."""
    out = []
    params = dict(params or {}, limit=page)
    data = get(path, params=params)
    for _ in range(max_pages):
        if not isinstance(data, dict):
            break
        out.extend(data.get("results") or [])
        nxt = data.get("next")
        if not nxt or len(data.get("results") or []) < page:
            break
        # 'next' is a path relative to /api/v1 (e.g. /api/v1/sites/...?...)
        nxt = nxt.split("/api/v1", 1)[-1]
        data = get(nxt)
    return out


def is_lag(port):
    """Logical link-aggregation interface (lag1 on AOS-CX, ae0 on Junos)."""
    p = str(port or "").lower()
    return p.startswith(("lag", "ae", "trk", "port-channel")) and p[-1:].isdigit()


def _switch_status(st):
    s = (st or "").lower()
    return "Up" if s in ("connected", "up", "online") else ("Down" if s else "")


def _central_switch(sw):
    """One Mist switch stats record -> Central-style summary + detail."""
    serial = sw.get("serial") or _plain(sw.get("mac"))
    ip = sw.get("ip") or (sw.get("ip_stat") or {}).get("ip")
    cpu_idle = _num((sw.get("cpu_stat") or {}).get("idle"))
    mem_used = _num((sw.get("memory_stat") or {}).get("usage"))
    modules = sw.get("module_stat") or []
    poe_w = temp = None
    fans = []
    for m in modules:
        poe = m.get("poe") or {}
        if _num(poe.get("power_draw")) is not None:
            poe_w = (poe_w or 0) + _num(poe.get("power_draw"))
        for t in m.get("temperatures") or []:
            c = _num(t.get("celsius"))
            if c and (temp is None or c > temp):
                temp = c
        fans += [f.get("status") for f in m.get("fans") or [] if f.get("status")]
    wired = ((sw.get("clients_stats") or {}).get("total") or {}).get("num_wired_clients")
    if wired is None and isinstance(sw.get("clients"), list):
        wired = len(sw["clients"])
    common = {
        "serial": serial, "name": sw.get("name") or sw.get("hostname") or serial,
        "model": sw.get("model"), "status": _switch_status(sw.get("status")),
        "ip_address": ip, "firmware_version": sw.get("version"),
        "macaddr": _mac_colons(sw.get("mac")),
        "cpu_utilization": round(100 - cpu_idle) if cpu_idle is not None else None,
        "mem_free": round(100 - mem_used) if mem_used is not None else None,
        "source": "mist", "mist_mac": _plain(sw.get("mac")),
    }
    detail = dict(common, **{
        "uptime": sw.get("uptime"),
        # Mist's uptime is as of last_seen; the page adds the time since then.
        "updated_at": sw.get("last_seen") or time.time(),
        "poe_consumption": round(poe_w, 1) if poe_w is not None else None,
        "temperature": f"{round(temp)}°C" if temp else None,
        "fan_speed": ", ".join(sorted(set(fans))) or None,
        "total_clients": wired,
        "nae_aggr_status": None,
    })
    summary = dict(common, client_count=wired)
    return summary, detail


def _central_port(p):
    up = bool(p.get("up"))
    speed = _num(p.get("speed"))
    duplex = None
    if "full_duplex" in p:
        duplex = "full" if p.get("full_duplex") else "half"
    poe_on = p.get("poe_on")
    if poe_on is None:
        poe_on = (_num(p.get("power_draw")) or 0) > 0
    xcvr = p.get("xcvr_part_number") or p.get("xcvr_model")
    port_id = p.get("port_id") or ""
    # A LAG is a logical interface: AOS-CX telemetry reports it as half
    # duplex, which is meaningless. Its member ports carry the real duplex.
    lag = is_lag(port_id)
    if lag:
        duplex = None
    # Mist reports xcvr_part_number "RJ45" on every copper port, so use the
    # media type to tell copper from optics.
    media = (p.get("media_type") or "").lower()
    if lag:
        phy = "LAG"
    elif media:
        phy = "RJ45" if media == "copper" else "SFP"
    else:
        phy = "SFP" if xcvr and str(xcvr).upper() != "RJ45" else "RJ45"
    vlans = p.get("vlan_ids")
    if isinstance(vlans, list) and vlans:
        vlan = vlans[0] if len(vlans) == 1 else ", ".join(str(v) for v in vlans)
    else:
        vlan = p.get("vlan") or p.get("port_vlan")
    mode = p.get("port_mode")
    power = _num(p.get("power_draw"))
    return {
        "port_number": port_id,
        "status": "Up" if up else "Down",
        "admin_state": "Down" if p.get("disabled") else "Up",
        "speed": speed if up else None,
        "duplex_mode": duplex if up else None,
        "power_consumption": round(power, 1) if power is not None else None,
        "poe_state": "Up" if poe_on else "Down",
        "vlan": vlan,
        "mode": mode.capitalize() if isinstance(mode, str) else mode,   # Central's spelling
        "is_uplink": bool(p.get("uplink")) or p.get("port_usage") == "uplink",
        "phy_type": phy,
        "intf_state_down_reason": None,
        # Mist has error counters Central does not; kept for later use.
        "rx_errors": p.get("rx_errors"), "tx_errors": p.get("tx_errors"),
        "neighbor": p.get("neighbor_system_name") or None,
        "source": "mist",
    }


def _central_client(c, switches_by_mac):
    dev_mac = _plain(_first(c.get("device_mac")) or c.get("last_device_mac"))
    sw = switches_by_mac.get(dev_mac, {})
    name = _first(c.get("hostname")) or c.get("last_hostname")
    return {
        "macaddr": _mac_colons(c.get("mac")),
        "name": name or _mac_colons(c.get("mac")),
        "hostname": name,
        "ip_address": _first(c.get("ip")) or c.get("last_ip"),
        "associated_device": sw.get("serial") or dev_mac,
        "associated_device_name": sw.get("name") or "",
        "interface_port": _first(c.get("port_id")) or c.get("last_port_id") or "",
        "vlan": _first(c.get("vlan")) or c.get("last_vlan"),
        "manufacturer": c.get("manufacture"),
        "source": "mist",
    }


def fetch(get, site_id, infra_macs=()):
    """Return {"switches": [...], "clients": [...], "infra_clients": [...],
    "ports": {serial: [...]}, "details": {serial: {...}}} in Central's shapes.
    ``get(path, params=)`` must return parsed JSON from the Mist API.
    ``infra_macs``: MACs of our own network gear (APs, Central switches,
    inventory.extra_infrastructure_macs), kept out of the client list."""
    infra_macs = {_plain(m) for m in infra_macs if m}
    raw = get(f"/sites/{site_id}/stats/devices", params={"type": "switch"}) or []
    if isinstance(raw, dict):           # an error body, e.g. {"detail": ...}
        raise RuntimeError(str(raw.get("detail") or raw)[:200])
    switches, details, by_mac = [], {}, {}
    for sw in raw:
        summary, detail = _central_switch(sw)
        switches.append(summary)
        details[summary["serial"]] = detail
        by_mac[summary["mist_mac"]] = summary
    if not switches:
        return {"switches": [], "clients": [], "ports": {}, "details": {}}

    ports = {s["serial"]: [] for s in switches}
    raw_port = {}                       # (switch serial, port id) -> Mist record
    for p in _search(get, f"/sites/{site_id}/stats/ports/search", {"type": "switch"}):
        sw = by_mac.get(_plain(p.get("mac")))
        if sw:
            raw_port[(sw["serial"], p.get("port_id"))] = p
        # The out-of-band management interface is not a switch port.
        if sw and str(p.get("port_id") or "").lower() not in ("mgmt", "vme", "em0", "fxp0"):
            ports[sw["serial"]].append(_central_port(p))

    clients = [_central_client(c, by_mac)
               for c in _search(get, f"/sites/{site_id}/wired_clients/search")]
    # Mist also lists the switches' own neighbours (APs, other switches) as
    # wired clients; drop entries for our own switch MACs.
    clients = [c for c in clients if _plain(c["macaddr"]) not in by_mac]

    # Mist's wired-client list also holds network gear: our APs, other
    # switches, a controller, and whatever is on the uplink port (the
    # firewall). Central did not list those as clients, so keep them apart:
    # counts and the Wired page skip them, gap analysis still treats them as
    # accounted for. (LLDP alone is not enough: PCs and printers send it too.)
    real, infra = [], []
    for c in clients:
        p = raw_port.get((c["associated_device"], c["interface_port"])) or {}
        is_infra = bool(p.get("uplink")) or _plain(c["macaddr"]) in infra_macs
        (infra if is_infra else real).append(c)
    return {"switches": switches, "clients": real, "infra_clients": infra,
            "ports": ports, "details": details}


def merge(central, mist_sw):
    """Fold Mist switches into the Central dict in place. A switch in both
    (e.g. mid-migration) is taken from Mist; its wired clients too."""
    if not mist_sw or not mist_sw.get("switches"):
        return central
    mist_serials = {s["serial"] for s in mist_sw["switches"]}
    mist_names = {s["name"] for s in mist_sw["switches"]}
    central["switches"] = [s for s in central.get("switches", [])
                           if s.get("serial") not in mist_serials] + mist_sw["switches"]
    infra = mist_sw.get("infra_clients") or []
    seen = {_plain(c["macaddr"]) for c in mist_sw["clients"] + infra}
    central["clients"] = [c for c in central.get("clients", [])
                          if _plain(c.get("macaddr")) not in seen
                          and c.get("associated_device") not in mist_serials
                          and c.get("associated_device_name") not in mist_names] + mist_sw["clients"]
    central["infra_wired"] = infra
    central["mist_ports"] = mist_sw["ports"]
    central["mist_details"] = mist_sw["details"]
    return central
