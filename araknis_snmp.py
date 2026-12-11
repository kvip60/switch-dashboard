import os
import subprocess

IF_TABLE = ".1.3.6.1.2.1.2.2.1"
IFX_TABLE = ".1.3.6.1.2.1.31.1.1.1"


def walk(ip, table):
    result = subprocess.run(
        ["snmpbulkwalk", "-On", "-OQe", "-t", "2", "-r", "1", ip, table],
        env={**os.environ, "SNMPCONFPATH": "/snmp"},
        capture_output=True, text=True, timeout=12, check=True,
    )
    interfaces = {}
    prefix = table + "."
    for line in result.stdout.splitlines():
        oid, sep, value = line.partition(" = ")
        if not sep or not oid.startswith(prefix):
            continue
        column, index = map(int, oid[len(prefix):].split("."))
        interfaces.setdefault(index, {})[column] = value
    return interfaces


def number(row, column):
    value = row.get(column, "")
    return int(value) if value.isdecimal() else None


def packets(row, columns):
    counts = [number(row, column) for column in columns]
    return sum(counts) if None not in counts else None


def ports(ip):
    legacy = walk(ip, IF_TABLE)
    extended = walk(ip, IFX_TABLE)
    result = []
    for index, row in sorted(legacy.items()):
        if number(row, 3) != 6 or not 1 <= index <= 52:
            continue
        extra = extended.get(index, {})
        status = {1: "up", 2: "down", 7: "down"}.get(number(row, 8), "unknown")
        if number(row, 7) == 2:
            status = "disable"
        speed = number(extra, 15) or 0
        desc = row.get(2, "").strip('"')
        desc = desc.translate(str.maketrans("", "", "<>&\"'"))
        result.append({
            "port": str(index), "interface": desc, "status": status,
            "speed": f"{speed / 1000:g}G" if speed >= 1000 else f"{speed}M" if speed else "",
            "rx_bytes": number(extra, 6), "tx_bytes": number(extra, 10),
            "rx_packets": packets(extra, (7, 8, 9)), "tx_packets": packets(extra, (11, 12, 13)),
            "rx_errors": number(row, 14), "tx_errors": number(row, 20),
            "rx_discards": number(row, 13), "tx_discards": number(row, 19),
        })
    if not result:
        raise ValueError("Araknis SNMP returned no physical port counters")
    return result
