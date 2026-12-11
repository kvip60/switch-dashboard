from pathlib import Path
import re
import time

import paramiko

from araknis_snmp import ports as araknis_ports


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def number(value):
    return int(value) if value.isdecimal() else None


def speed_label(speed):
    return f"{speed / 1000:g}G" if speed >= 1000 else f"{speed}M" if speed > 0 else ""


class LocalTrafficScraper:
    def __init__(self, config):
        self.config = config

    def scrape_mac_table(self):
        return []

    def scrape_transceiver(self):
        return None

    def scrape(self):
        config = self.config
        collector = {
            "unraid-local": self.unraid_ports,
            "araknis-snmp": lambda: araknis_ports(config["ip"]),
            "opnsense-ssh": self.opnsense_ports,
            "local-switch-pending": lambda: [],
        }[config["model"]]
        ports = collector()
        return {
            "name": config["name"], "ip": config["ip"], "model": config.get("display_model", config["name"]),
            "ports": ports, "timestamp": time.time(),
            "error": "" if ports else "Switch traffic monitoring is awaiting setup.",
        }

    def unraid_ports(self):
        ports = []
        for iface, description in self.config["interfaces"].items():
            path = Path("/sys/class/net") / iface
            if not path.exists():
                continue
            state = read(path / "operstate")
            port = {
                "port": iface, "interface": description,
                "status": "up" if state in ("up", "unknown") else "down",
                "duplex": read(path / "duplex").capitalize(),
                "speed": speed_label(number(read(path / "speed")) or 0),
            }
            for direction in ("rx", "tx"):
                for counter in ("bytes", "packets", "errors", "dropped"):
                    key = f"{direction}_{counter}"
                    destination = f"{direction}_discards" if counter == "dropped" else key
                    port[destination] = number(read(path / "statistics" / key))
            ports.append(port)
        return ports

    def opnsense_ports(self):
        with paramiko.SSHClient() as client:
            client.load_host_keys("/ssh/known_hosts")
            client.connect(self.config["ip"], username="root", key_filename="/ssh/opnsense",
                           timeout=5, banner_timeout=5, auth_timeout=5,
                           allow_agent=False, look_for_keys=False)
            _, stdout, _ = client.exec_command("interface-counters", timeout=8)
            output = stdout.read().decode("utf-8")
            if stdout.channel.recv_exit_status() != 0:
                raise ValueError("OPNsense interface collection failed")
        stats, media = output.split("===IFCONFIG===", 1)
        details = {
            block.split(":", 1)[0]: block
            for block in re.split(r"(?m)^(?=\w+: flags=)", media)
            if ": flags=" in block
        }
        rows = {}
        for line in stats.splitlines():
            fields = line.split()
            if len(fields) < 12 or not fields[2].startswith("<Link#"):
                continue
            iface = fields[0].rstrip("*")
            rx_packets, rx_errors, rx_dropped, rx_bytes, tx_packets, tx_errors, tx_bytes, _, tx_dropped = map(number, fields[-9:])
            info = details.get(iface, "")
            speed = re.search(r"(?im)^\s+media:.*?\b(\d+)base", info)
            status = "up" if not fields[0].endswith("*") and "UP," in info and "status: no carrier" not in info else "down"
            rows[iface] = {
                "port": iface, "status": status, "speed": speed_label(int(speed[1])) if speed else "",
                "duplex": "Full" if "full-duplex" in info else "Half" if "half-duplex" in info else "",
                "rx_packets": rx_packets, "rx_errors": rx_errors, "rx_discards": rx_dropped, "rx_bytes": rx_bytes,
                "tx_packets": tx_packets, "tx_errors": tx_errors, "tx_discards": tx_dropped, "tx_bytes": tx_bytes,
            }
        return [dict(rows[iface], interface=label)
                for iface, label in self.config["interfaces"].items() if iface in rows]
