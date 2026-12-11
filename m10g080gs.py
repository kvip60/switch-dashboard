"""M10G080GS 1.1.1.29 native JSON API adapter (stdlib only)."""
import base64
import json
import re
import secrets
import time
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar


def _request(scraper, path, fields=None):
    body = None if fields is None else urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(scraper.base_url + path, data=body,
        headers={"Referer": scraper.base_url + "/login.html",
                 "Content-Type": "application/x-www-form-urlencoded"})
    with scraper._opener.open(req, timeout=15) as response:
        result = json.load(response)
    if not isinstance(result, dict):
        raise ValueError("Unexpected M10G080GS API response")
    return result


def _get(scraper, path):
    result = _request(scraper, path)
    if not isinstance(result.get("data"), dict):
        raise ValueError("M10G080GS session expired or invalid response")
    return result["data"]


def login(scraper, template):
    cfg = template["login"]
    if scraper._opener is not None:
        try:
            if _get(scraper, cfg["status_url"]).get("status") == "ok":
                return
        except (ValueError, OSError):
            pass
    scraper._cj = CookieJar()
    scraper._opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(scraper._cj))
    try:
        info = _get(scraper, cfg["info_url"])
        modulus = int(info["modulus"], 16)
        size = (modulus.bit_length() + 7) // 8
        password = scraper.password.encode("utf-8")
        if len(password) > size - 11:
            raise ValueError("Password exceeds RSA block size")
        padding = bytearray()
        while len(padding) < size - len(password) - 3:
            value = secrets.token_bytes(1)
            if value != b"\x00":
                padding.extend(value)
        block = b"\x00\x02" + padding + b"\x00" + password
        encrypted = pow(int.from_bytes(block, "big"), 65537, modulus).to_bytes(size, "big")
        result = _request(scraper, cfg["url"], {
            "_ds": "1", "username": scraper.username,
            "password": base64.b64encode(encrypted).decode("ascii"), "_de": "1"})
        if result.get("status") != "ok":
            raise ValueError("M10G080GS login rejected")
        for _ in range(20):
            status = _get(scraper, cfg["status_url"]).get("status")
            if status == "ok":
                return
            if status != "authing":
                raise ValueError("M10G080GS authentication failed")
            time.sleep(0.25)
        raise TimeoutError("M10G080GS authentication timed out")
    except Exception:
        scraper._opener = None
        scraper._cj = None
        raise


def scrape(scraper, template):
    login(scraper, template)
    info = _get(scraper, template["device_info"]["url"])
    raw_ports = _get(scraper, template["ports"]["url"])["ports"]
    if len(raw_ports) != scraper.port_count:
        raise ValueError("M10G080GS port count does not match configuration")
    ports = []
    for idx, raw in enumerate(raw_ports):
        data = _get(scraper, template["statistics"]["url"] + "&selPort=" + str(idx))
        counters = {c["name"].strip(): int(c["val"])
                    for group in data["cnts"] for c in group["cnts"]}
        # These are real octet counters; never estimate bytes from packet counts.
        tx_bytes, rx_bytes = counters["ifOutOctets"], counters["ifInOctets"]
        enabled, up = raw["adminStatus"], raw["operStatus"]
        duplex = raw.get("operDuplex", "")
        ports.append({
            "port": str(idx + 1), "status": "disable" if not enabled else "up" if up else "down",
            "link": "Disabled" if not enabled else "Link Up" if up else "Link Down",
            "speed": "Disabled" if not enabled else raw.get("operSpeed", "Auto"),
            "duplex": "Full" if "Full" in duplex else "Half" if "Half" in duplex else "",
            "flow_control": "Enabled" if raw.get("operFlowCtrl", False) else "Disabled",
            "tx_packets": counters.get("ifOutUcastPkts", 0) + counters.get("ifOutNUcastPkts", 0),
            "rx_packets": counters.get("ifInUcastPkts", 0) + counters.get("ifInNUcastPkts", 0),
            "tx_errors": counters.get("ifOutErrors"),
            "rx_errors": counters.get("ifInErrors"),
            "tx_discards": counters.get("ifOutDiscards"),
            "rx_discards": counters.get("ifInDiscards"),
            "tx_bytes": tx_bytes, "rx_bytes": rx_bytes})
    dhcp = _get(scraper, template["dhcp_snooping"]["url"])
    igmp = _get(scraper, template["igmp"]["url"])
    jumbo = _get(scraper, template["jumbo_frame"]["url"])["jumbo"]
    uptime_raw = info.get("sysUpTime", "")
    uptime_match = re.search(r"\[(\d+),(\d+),(\d+),(\d+)\]", uptime_raw)
    uptime = " ".join(v + unit for v, unit in zip(uptime_match.groups(), ("d", "h", "m", "s"))) if uptime_match else uptime_raw
    return {"name": scraper.name, "ip": scraper.ip, "model": template["model"],
            "mac": info.get("sysMac", ""), "firmware": info.get("fwVer", "").strip(),
            "uptime": uptime, "ports": ports, "timestamp": time.time(),
            "dhcp_snooping": {"enabled": dhcp["state"], "ports": {
                str(i + 1): "Trusted" if p["trusted"] else "Untrusted"
                for i, p in enumerate(dhcp["ports"][:len(ports)])}},
            "igmp": {"enabled": igmp["state"], "entries": []},
            "jumbo_frame": {"enabled": int(jumbo) > 1522, "size": str(jumbo)}}


def mac_table(scraper, template):
    login(scraper, template)
    entries = _get(scraper, template["mac_table"]["url"])["entries"]
    result = []
    for entry in entries:
        match = re.fullmatch(r"TE(\d+)", entry.get("port", ""))
        if not match:
            continue
        raw_type = entry.get("type", "")
        result.append({"mac": entry["macAddr"], "port": match.group(1),
                       "vlan": str(entry["vlan"]),
                       "type": "Static" if "Static" in raw_type else "Dynamic"})
    return result
