"""
Recommendations: changes worth making, worked out from the live data.

"Needs attention" (attention.py) lists what is wrong right now. This module
suggests improvements across every source the dashboard reads: Wi-Fi,
switches, clients, Proxmox, the backup server, the NAS, the firewall and
the device inventory. Each recommendation says what was seen, why it
matters and what to do, with a rough impact (high / medium / low).

Every rule is independent and guarded: a source that is missing or not yet
polled simply produces no recommendations. Recommendations can be hidden
for a while; that state lives in data_dir/recommendations.json (same format
as attention.json).
"""
import hashlib
import re
import time

IMPACT = {"high": 0, "medium": 1, "low": 2}
HIDE_DAYS = (30, 90, 365)

# area key -> (label, link)
AREAS = {
    "wifi":     ("Wi-Fi", "/wireless-health"),
    "clients":  ("Clients", "/client-issues"),
    "switches": ("Switches", "/switches"),
    "proxmox":  ("Proxmox", "/proxmox"),
    "backups":  ("Backups", "/proxmox#backup-server"),
    "nas":      ("NAS", "/nas"),
    "firewall": ("Firewall", "/firewall"),
    "devices":  ("Devices", "/devices"),
}

# Vendors whose wired devices are almost always gigabit-capable, so a
# 100 Mbps link usually means a cable or port problem.
_GIGABIT_VENDORS = ("hewlett", "hp inc", "intel", "dell", "lenovo", "apple", "synology", "asrock",
                    "asustek", "giga-byte", "gigabyte", "micro-star", "supermicro", "proxmox",
                    "qnap", "raspberry", "microsoft")


def _rec(area, impact, title, why, action, key=None, items=None, reset=None):
    label, href = AREAS[area]
    k = hashlib.sha1(f"{area}|{key or re.sub(r'[0-9.]+', '#', title.lower())}".encode()).hexdigest()[:12]
    return {"area": area, "area_label": label, "href": href, "impact": impact, "title": title,
            "why": why, "action": action, "examples": items or [], "key": k, "reset": reset}


def _names(xs, n=6):
    xs = [x for x in xs if x]
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def _ago(ts):
    s = max(0, time.time() - (ts or 0))
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)} min ago"
    if s < 86400:
        return f"{int(s // 3600)} h ago"
    return f"{int(s // 86400)} days ago"


def _colon(m):
    h = (m or "").replace(":", "").replace("-", "").lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else (m or "")


def _snap(g, name):
    mon = g.get(name)
    try:
        return mon.snapshot() if mon else None
    except Exception:
        return None


# ── Wi-Fi ────────────────────────────────────────────────────────────────────

def wifi(g, d):
    import ui
    out = []
    mist = d.get("mist", {})
    aps, clients = mist.get("aps", []), mist.get("clients", [])
    if not aps:
        return out

    rf = ui.radios(aps)
    b24 = next((b for b in rf["bands"] if b["band"] == "24"), None)
    shared = [o for o in rf["overlaps"] if o["band"] == "2.4 GHz"]
    if b24 and shared and (b24["max"] or 0) >= 30:
        pairs = "; ".join(f"{' & '.join(o['aps'])} on channel {o['channel']}" for o in shared)
        out.append(_rec(
            "wifi", "medium", "Reduce 2.4 GHz overlap between neighbouring access points",
            f"{pairs}. The 2.4 GHz band is up to {b24['max']}% busy with {b24['clients']} devices on it. "
            f"With {b24['radios']} access points and only three non-overlapping 2.4 GHz channels (1, 6, 11), "
            "neighbours on one channel take turns to talk.",
            "In Mist, lower the 2.4 GHz transmit power on these access points (or turn 2.4 GHz off on one "
            "of each pair if the others cover its area). Smaller 2.4 GHz cells overlap less, and Mist's "
            "radio management then re-plans channels.", key="24-overlap"))

    if clients:
        wh = g["analyze_wireless_health"](clients, aps)
        poor = [w for w in wh["weak_clients"] if w["severity"] == "poor"]
        cov = next((s for s in d.get("sle_cards") or [] if s.get("metric") == "coverage"), None)
        if len(poor) >= 3 or (cov and (cov.get("success") or 100) < 95):
            by_ap = {}
            for w in wh["weak_clients"]:
                by_ap[w["ap_name"]] = by_ap.get(w["ap_name"], 0) + 1
            top = max(by_ap.items(), key=lambda kv: kv[1]) if by_ap else None
            cov_txt = (f" Mist's coverage score is {cov['success']}% over the last day"
                       f"{(' (main cause: ' + cov['top_classifier']['name'].lower() + ')') if (cov.get('top_classifier') or {}).get('name') else ''}."
                       if cov else "")
            out.append(_rec(
                "wifi", "medium" if len(poor) >= 3 else "low", "Improve Wi-Fi coverage for weak devices",
                f"{len(wh['weak_clients'])} devices are on a weak signal (-70 dBm or worse), {len(poor)} of them "
                f"poor (-75 dBm or worse)"
                + (f"; {top[1]} connect through {top[0]}" if top and top[1] > 1 else "") + "." + cov_txt,
                "Weak devices connect slowly and resend data, which slows everyone on that radio. Move fixed "
                "devices (plugs, cameras, thermostats) a little or turn them so they face an access point; if "
                "several sit in one area far from every AP, that area needs an AP closer to it.",
                key="weak-coverage",
                items=[f"{w['name']} · {w['rssi']} dBm via {w['ap_name']}" for w in poor[:8]]))

        noisy = [r for r in ui.worst_links(clients, aps, n=50)
                 if (r["retry"] or 0) >= 30 and (r["rssi"] or -100) > -70]
        if noisy:
            out.append(_rec(
                "wifi", "low", "Check devices that resend a lot despite a good signal",
                ("1 device resends 30% or more of its data" if len(noisy) == 1 else
                 f"{len(noisy)} devices resend 30% or more of their data")
                + " even though the signal is fine. That points at interference nearby or a poor Wi-Fi radio "
                "in the device, not at coverage.",
                "Look for microwaves, Bluetooth hubs, baby monitors or USB 3 devices near them, and update their "
                "firmware. Cheap 2.4 GHz devices often stay this way; it only matters if they misbehave.",
                key="noisy-links",
                items=[f"{r['name']} · {r['retry']}% resent at {r['rssi']} dBm ({r['ap']})" for r in noisy[:8]]))

        def label(c):
            return f"{c.get('hostname') or _colon(c.get('mac'))} · {c.get('ip') or 'no IP'}"
        legacy = [label(c) for c in clients if (c.get("proto") or "").lower() in ("g", "b", "a")]
        parked = [label(c) for c in clients
                  if c.get("dual_band") and str(c.get("band") or "").startswith("2")]
        if legacy:
            out.append(_rec(
                "wifi", "low", "Replace or rewire very old Wi-Fi devices",
                f"{len(legacy)} device{'s use' if len(legacy) != 1 else ' uses'} Wi-Fi 3 (802.11g/a/b). "
                "They talk slowly, so they hold the channel longer and every other device on that radio waits.",
                "If the device has an Ethernet port, plug it in; otherwise consider a newer model when convenient.",
                key="legacy", items=legacy[:8]))
        if parked:
            out.append(_rec(
                "wifi", "low", "Move dual-band devices off 2.4 GHz",
                ("1 device that can use 5 GHz is" if len(parked) == 1 else
                 f"{len(parked)} devices that can use 5 GHz are") + " on 2.4 GHz, the busier band.",
                "Mist's band steering already nudges them. If one stays, forget and rejoin the network on it, "
                "or move it nearer an access point (devices fall back to 2.4 GHz when 5 GHz is weak).",
                key="parked", items=parked[:12]))
    return out


# ── Clients (Mist connection failures) ───────────────────────────────────────

def clients(g, d):
    out = []
    fails = d.get("client_failures") or []
    if not fails:
        return out

    def who(f):
        return f.get("hostname") or f.get("mac") or "unknown"

    psk = [f for f in fails if f.get("type") == "MARVIS_EVENT_CLIENT_AUTH_FAILURE"
           and "psk" in str(f.get("text", "")).lower()]
    if psk:
        devs = sorted({who(f) for f in psk})
        out.append(_rec(
            "clients", "medium", "Fix saved Wi-Fi passwords",
            f"{len(psk)} sign-in attempt{'s' if len(psk) != 1 else ''} in the last day failed with a wrong "
            f"password, from {len(devs)} device{'s' if len(devs) != 1 else ''}.",
            "On each device, forget the network and join again with the current password. An unknown name "
            "here can also be a visitor's or a neighbour's device guessing; if so, ignore it.",
            key="wrong-psk", items=devs))

    v6 = [f for f in fails if f.get("type") == "MARVIS_EVENT_CLIENT_DHCPV6_FAILURE"]
    if v6:
        devs = sorted({who(f) for f in v6})
        out.append(_rec(
            "clients", "low", "Answer or stop IPv6 settings requests (DHCPv6)",
            f"{len(devs)} device{'s' if len(devs) != 1 else ''} ({_names(devs)}) asked for IPv6 settings "
            f"{len(v6)} times in the last day and nothing answered. The router's IPv6 announcements tell "
            "devices to ask a DHCPv6 server for extra settings, but none is running.",
            "In OPNsense, either enable DHCPv6 on LAN (stateless is enough, to hand out DNS servers) or change "
            "Router Advertisements on LAN so they no longer set the 'other configuration' flag. Either way "
            "these failures stop, and Client Issues gets much quieter.",
            key="dhcpv6"))

    pub = {}
    for f in fails:
        m = re.search(r"from (\S+) to (\d+\.\d+\.\d+\.\d+)", str(f.get("text", "")))
        if f.get("category") == "dns" and m and not m.group(2).startswith(("10.", "192.168.", "172.")):
            pub.setdefault(who(f), set()).add(m.group(2))
    if pub:
        out.append(_rec(
            "clients", "low", "Point all devices at your own DNS",
            f"{len(pub)} device{'s use' if len(pub) != 1 else ' uses'} public DNS servers directly "
            f"({_names(sorted({s for v in pub.values() for s in v}), 4)}) instead of the firewall, and some of "
            "those lookups failed. Lookups that skip the firewall also skip any filtering or logging it does.",
            "Optional: in OPNsense add a NAT port forward on LAN that sends all port 53 traffic to the "
            "firewall's own resolver. Devices with hard-coded DNS then use it without any change on them.",
            key="public-dns", items=sorted(pub)))
    return out


# ── Switches ─────────────────────────────────────────────────────────────────

def switches(g, d):
    import ui
    out = []
    central = d.get("central", {})
    if not central.get("switches"):
        return out
    v = ui.switches_view(g)
    mac_vendor = g.get("mac_vendor") or (lambda m: "")

    for sw in v["switches"]:
        for p in sw["errored"]:
            dev = _names([x["name"] for x in p["devices"]], 2)
            out.append(_rec(
                "switches", "medium", f"Replace the cable on {sw['name']} port {p['port']}",
                f"Port {p['port']}{(' (' + dev + ')') if dev else ''} has {p['errors']:,} receive/transmit "
                f"error{'s' if p['errors'] != 1 else ''}"
                + (f" since the count was reset {_ago(p['reset_at'])}" if p.get("reset_at") else "")
                + ". Errors on one port almost always mean a damaged cable, a loose connector or a failing "
                "network port on the device.",
                "Swap the patch cable first, then reset the error count below. If new errors appear, try "
                "another switch port, then the device's own network port.",
                key=f"errors|{sw['name']}|{p['port']}", reset={"serial": sw["serial"], "port": p["port"]}))

        slow = []
        for p in sw["slow"]:
            for x in p["devices"]:
                vend = (mac_vendor((x.get("mac") or "").upper()) or "").lower()
                if any(w in vend for w in _GIGABIT_VENDORS):
                    slow.append(f"{x['name']} on port {p['port']} ({(p['speed_label'])})")
        if slow:
            out.append(_rec(
                "switches", "medium", f"Check cables for computers stuck at 100 Mbps on {sw['name']}",
                ("1 device that normally runs at gigabit is" if len(slow) == 1 else
                 f"{len(slow)} devices that normally run at gigabit are")
                + " linked at 100 Mbps or less. That usually means a "
                "damaged cable or one with only two of its four pairs working.",
                "Replace the patch cable (Cat 5e or better). If the speed stays at 100 Mbps, check the wall "
                "jack or the device's network settings.", key=f"slow|{sw['name']}", items=slow))

    sources = {s.get("source") or "central" for s in central.get("switches", [])}
    if len(sources) > 1:
        legacy = [s.get("name") for s in central.get("switches", []) if (s.get("source") or "central") != "mist"]
        out.append(_rec(
            "switches", "low", "Manage all switches from one place",
            f"{_names(legacy)} {'is' if len(legacy) == 1 else 'are'} still managed by Aruba Central while the "
            "other switch is in Mist. Two clouds mean two places to change settings, two sets of firmware "
            "policies and two logins.",
            "Move the remaining switch to Mist the same way as the first one. The dashboard reads both, so "
            "nothing here needs changing when you do.", key="two-clouds"))
    if len(v["firmware"]) > 1:
        out.append(_rec(
            "switches", "low", "Bring switch firmware in line",
            f"The switches run different firmware ({' and '.join(v['firmware'])}). Mixed versions are not "
            "a problem by themselves, but fixes and features then differ between switches.",
            "When convenient, upgrade the older switch to the same release train (in Mist or Central, during "
            "a quiet hour; the switch restarts).", key="fw-mix"))
    return out


# ── Proxmox ──────────────────────────────────────────────────────────────────

def proxmox(g, d):
    out = []
    s = _snap(g, "PVE")
    if not s or not s.get("nodes"):
        return out
    nodes = [n for n in s["nodes"] if n.get("online")]
    guests = s.get("guests") or []

    cand = [x for x in guests if x.get("repl") and not x.get("ha") and x.get("status") == "running"]
    if cand and (s.get("ha") or {}).get("quorum"):
        out.append(_rec(
            "proxmox", "medium", "Add replicated guests to high availability",
            f"{len(cand)} running guest{'s are' if len(cand) != 1 else ' is'} replicated to another node but "
            f"not in HA ({_names([x['name'] for x in cand])}). If their node fails, the copy is there but "
            "nothing starts it; you would have to do it by hand.",
            "In Proxmox, Datacenter → HA → Add each guest that should restart on its own. Leave out guests "
            "tied to hardware on one node (for example a GPU or USB device), since they cannot start elsewhere.",
            key="ha-candidates", items=[f"{x['name']} ({x['node']} → {x['repl'].get('target')})" for x in cand]))

    # memory headroom for failover
    free = {n["name"]: round(n.get("mem_total_gb", 0) * (100 - (n.get("mem") or 0)) / 100, 1) for n in nodes}
    for n in nodes:
        if (n.get("mem") or 0) < 85:
            continue
        ha_here = [x for x in guests if x.get("node") == n["name"] and x.get("ha") and x.get("status") == "running"]
        ha_gb = sum(x.get("mem_gb") or 0 for x in ha_here)
        others = sum(v for k, v in free.items() if k != n["name"])
        out.append(_rec(
            "proxmox", "high" if ha_gb > others else "medium", f"Free up memory on {n['name']}",
            f"{n['name']} uses {n['mem']}% of its {n.get('mem_total_gb')} GB, leaving about {free[n['name']]} GB. "
            "When another node fails, HA restarts that node's guests where memory is free, and a full node "
            "cannot take any."
            + (f" Its own HA guests need {ha_gb:g} GB, more than the {others:g} GB free on the other nodes."
               if ha_gb > others else ""),
            "Move a guest from this node to one with more free memory (Migrate), lower memory on guests that "
            "do not need it, or add RAM.", key=f"mem|{n['name']}"))

    full = [x for x in guests if x.get("status") == "running" and (x.get("mem") or 0) >= 95]
    if full:
        out.append(_rec(
            "proxmox", "low", "Check guests that show full memory",
            f"{_names([x['name'] for x in full])} show {', '.join(str(x.get('mem')) + '%' for x in full[:4])} "
            "memory use. For a VM, Proxmox counts the guest's disk cache as used unless the QEMU guest agent "
            "reports otherwise, so this may be harmless.",
            "Inside the guest, run free -m. If 'available' is low, raise the VM's memory; if not, installing "
            "the QEMU guest agent makes Proxmox show the real figure.", key="guest-mem",
            items=[f"{x['name']} · {x.get('mem')}% of {x.get('mem_gb')} GB on {x.get('node')}" for x in full]))

    vers = {n.get("pve") for n in nodes if n.get("pve")}
    if len(vers) > 1:
        out.append(_rec(
            "proxmox", "low", "Update all Proxmox nodes to the same version",
            f"The nodes run different Proxmox versions ({', '.join(sorted(vers))}). A cluster works best when "
            "every node is on the same version, particularly for migration and HA.",
            "Update the older nodes one at a time, migrating their guests off first.", key="pve-vers"))
    return out


# ── Backups (Proxmox Backup Server) ─────────────────────────────────────────

def backups(g, d):
    out = []
    s = _snap(g, "PBS")
    if not s or not s.get("stores"):
        return out
    jobs = s.get("jobs") or []
    pve = _snap(g, "PVE") or {}

    if not any(j.get("kind") == "sync" or j.get("remote") for j in jobs):
        stor = [x.get("name", "") for x in pve.get("storage") or []]
        same_box = [n for n in stor if n.lower().startswith("synology")]
        why = ("All backups sit in one place: the backup server has no sync job copying them anywhere else. "
               "A fire, theft, ransomware or a failed array would take the backups with everything else.")
        if len(set(same_box)) > 1:
            why += (f" Proxmox's storage names ({', '.join(sorted(set(same_box)))}) suggest the backups and "
                    "some VM disks are on the same Synology.")
        out.append(_rec(
            "backups", "high", "Keep a copy of your backups off-site", why,
            "Add a second copy outside the house: a PBS remote and sync job (to another PBS, or a hosted one), "
            "or Synology Hyper Backup / Cloud Sync of the datastore folder to cloud storage. Encrypt it.",
            key="offsite"))

    guest_ids = {str(x.get("vmid")) for x in pve.get("guests") or []}
    for st in s["stores"]:
        groups = (st.get("snapshots") or {}).get("groups") or []
        gone = [x for x in groups if guest_ids and x.get("id") not in guest_ids and (x.get("age") or 0) > 30 * 86400]
        full_in = st.get("full_in")
        soon = full_in is not None and full_in < 120 * 86400
        if gone:
            out.append(_rec(
                "backups", "medium" if soon else "low", f"Delete backups of guests that no longer exist",
                f"Datastore {st['name']} still holds {sum(x.get('count') or 0 for x in gone)} backups of "
                f"{len(gone)} guest{'s' if len(gone) != 1 else ''} that are no longer in the cluster. Pruning "
                "keeps a guest's last backups forever once it stops getting new ones.",
                "If you do not need them, remove these groups in the PBS web interface (Datastore → Content → "
                "the group → Remove); garbage collection frees the space on its next run.",
                key=f"gone|{st['name']}",
                items=[f"{x['group']} {x.get('comment') or ''} · {x.get('count')} backups, newest "
                       f"{round((x.get('age') or 0) / 86400)} days ago" for x in gone]))
        if soon:
            keep = next((j.get("keep") for j in jobs if j.get("kind") == "prune" and j.get("store") == st["name"]), None)
            keep_txt = (", ".join(f"{v} {k}" for k, v in keep.items()) if keep else "")
            out.append(_rec(
                "backups", "medium", f"Make room on datastore {st['name']}",
                f"At the current rate the datastore fills up in about {round(full_in / 86400)} days "
                f"({st.get('used_pct')}% used, {st.get('free_gb')} GB free). When it is full, nightly backups fail."
                + (f" Retention keeps {keep_txt}." if keep_txt else ""),
                "Keep fewer backups (for example fewer monthly ones), remove backups of guests you no longer "
                "need, or give the datastore more space.", key=f"fill|{st['name']}"))

    if not any(j.get("kind") == "verify" for j in jobs):
        out.append(_rec(
            "backups", "medium", "Schedule backup verification",
            "No verify job is set up, so nothing checks that backups can still be read back.",
            "In PBS, Datastore → Verify Jobs → Add, weekly, skipping backups verified in the last 30 days.",
            key="verify"))
    return out


# ── NAS ──────────────────────────────────────────────────────────────────────

def nas(g, d):
    out = []
    s = _snap(g, "NAS")
    if not s or not s.get("updated") or s.get("error"):
        return out
    if not s.get("ups") and "ups" not in (s.get("missing") or {}):
        pve = _snap(g, "PVE") or {}
        nfs = [x.get("name") for x in pve.get("storage") or [] if x.get("type") == "nfs"]
        out.append(_rec(
            "nas", "medium", "Connect a UPS to the NAS",
            "The NAS reports no UPS. A power cut during a write can damage the volume"
            + (f", and Proxmox keeps VM disks on it ({_names(sorted(set(nfs)))}), so those VMs would lose "
               "their disks mid-write too." if nfs else "."),
            "Plug a UPS's USB cable into the NAS and turn it on under Control Panel → Hardware & Power → UPS. "
            "If the same UPS powers other machines, enable the NAS's network UPS server so they shut down "
            "cleanly as well.", key="ups"))
    hot = [x for x in s.get("disks") or [] if (x.get("temp") or 0) >= 45]
    if hot:
        out.append(_rec(
            "nas", "low", "Improve NAS cooling",
            f"{_names([x['name'] + ' ' + str(x['temp']) + ' °C' for x in hot])}. Drives last longest below "
            "about 45 °C.",
            "Clean the dust filters, give the NAS more space around it, or set the fan mode to cooler in "
            "Control Panel → Hardware & Power.", key="hot"))
    return out


# ── Firewall ─────────────────────────────────────────────────────────────────

def firewall(g, d):
    out = []
    s = _snap(g, "OPN_EXTRAS")
    if not s:
        return out
    svc = s.get("services") or []
    upnp = [x for x in svc if "upnp" in (x.get("description") or "").lower() and x.get("running")]
    if upnp:
        out.append(_rec(
            "firewall", "medium", "Turn off UPnP unless something needs it",
            "UPnP / NAT-PMP is running, which lets any device on the network open ports from the internet to "
            "itself without asking. Smart-home and IoT devices are the usual users, and the usual risk.",
            "If no game console or app needs it, stop and disable it in OPNsense (Services → Universal Plug and "
            "Play). If something does need it, restrict it in the UPnP settings to that device's address.",
            key="upnp"))
    h = s.get("health") or {}
    if (h.get("disk_pct") or 0) >= 70:
        out.append(_rec(
            "firewall", "low", "Free space on the firewall's disk",
            f"The firewall's disk is {h['disk_pct']}% full. Logs and NetFlow data grow until it is full, and "
            "a full disk stops logging and can stop updates.",
            "In OPNsense, lower log retention (System → Settings → Logging) or clear old NetFlow data "
            "(Reporting → Settings).", key="fw-disk"))
    return out


# ── Devices ──────────────────────────────────────────────────────────────────

def devices(g, d):
    out = []
    hosts = (g.get("_arp_cache") or {}).get("hosts") or []
    if not hosts:
        return out
    norm = lambda m: (m or "").replace(":", "").replace("-", "").lower()
    named = {norm(x.get("mac")) for x in (d.get("opnsense") or {}).get("dhcp_leases") or [] if x.get("hostname")}
    central = d.get("central", {})
    for c in central.get("clients", []) + central.get("infra_wired", []):
        n = c.get("hostname") or c.get("name") or ""
        if n and n.lower() != (c.get("macaddr") or "").lower():
            named.add(norm(c.get("macaddr")))
    named |= {norm(c.get("mac")) for c in (d.get("mist") or {}).get("clients", []) if c.get("hostname")}
    named |= {norm(a.get("mac")) for a in (d.get("mist") or {}).get("aps", [])}
    unnamed = [h for h in hosts if norm(h.get("mac")) not in named]
    if len(unnamed) >= 5:
        out.append(_rec(
            "devices", "low", "Give unnamed devices a name",
            f"{len(unnamed)} of {len(hosts)} devices on the network have no name anywhere (no DHCP host name, "
            "and none in Mist or on the switches), so every page shows them as a bare address.",
            "In OPNsense, add a DHCP static mapping with a description for each (Services → DHCPv4 → LAN), "
            "or set a host name on the device. Static-address devices only need the description.",
            key="unnamed", items=[f"{h.get('ip')} · {h.get('mac')}" for h in
                                  sorted(unnamed, key=lambda h: tuple(int(p) for p in h['ip'].split('.')))[:12]]))
    return out


RULES = (wifi, clients, switches, proxmox, backups, nas, firewall, devices)


def collect(g):
    d = g["get_data"]()
    out = []
    for rule in RULES:
        try:
            out += rule(g, d)
        except Exception as e:                  # one broken rule must not hide the rest
            print(f"[RECOMMENDATIONS] {rule.__name__}: {type(e).__name__}: {e}", flush=True)
    seen, recs = set(), []
    for r in out:
        if r["key"] not in seen:
            seen.add(r["key"])
            recs.append(r)
    recs.sort(key=lambda r: (IMPACT[r["impact"]], list(AREAS).index(r["area"])))
    return recs


def view(g, state):
    now = time.time()
    recs = collect(g)
    _, hidden = state.touch({r["key"] for r in recs}, now)
    shown = [r for r in recs if r["key"] not in hidden]
    return {
        "recs": shown,
        "hidden": [dict(r, until=hidden[r["key"]]["until"]) for r in recs if r["key"] in hidden],
        "counts": {k: sum(1 for r in shown if r["impact"] == k) for k in IMPACT},
        "areas": [(a, AREAS[a][0], sum(1 for r in shown if r["area"] == a)) for a in AREAS
                  if any(r["area"] == a for r in shown)],
        "hide_days": HIDE_DAYS,
    }
