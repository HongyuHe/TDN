"""Capture one untagged Ethernet delivery through inner MACsec and outer ESP on Linux."""
import ctypes
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

if __package__ in (None, "") and (Path(__file__).resolve().parents[1] / "datapath").exists():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/construction/evidence"))
from manual_pairing_lab import Lab


def clock():
    return datetime.now(timezone.utc).isoformat()


def configure(lab):
    for site in "AB":
        for prefix, role in [("H", "host"), ("I", "inner"), ("O", "outer"), ("F", "outer-firewall")]:
            lab.node(prefix + site, role, site)
            lab.run(["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"], prefix + site)
        lab.link("H" + site, "red", "I" + site, "red", zone="red")
        lab.link("I" + site, "gray", "O" + site, "innerframes", zone="gray")
    lab.link("OA", "black", "FA", "inside", "192.0.2.1/30", "192.0.2.2/30", "black")
    lab.link("FA", "outside", "FB", "outside", "198.51.100.1/30", "198.51.100.2/30", "black")
    lab.link("FB", "inside", "OB", "black", "192.0.3.2/30", "192.0.3.1/30", "black")
    for node, dst, via in [("OA", "default", "192.0.2.2"), ("OB", "default", "192.0.3.2"),
                           ("FA", "192.0.3.0/30", "198.51.100.2"), ("FB", "192.0.2.0/30", "198.51.100.1")]:
        lab.route(node, dst, via)
    lab.run(["ip", "addr", "add", "10.11.0.2/32", "dev", "lo"], "OA")
    lab.run(["ip", "addr", "add", "10.21.0.2/32", "dev", "lo"], "OB")
    lab.esp("OA", "OB", "192.0.2.1", "192.0.3.1", "10.11.0.2/32", "10.21.0.2/32", 200, "outer")
    lab.l2tp("OA", "OB", "10.11.0.2", "10.21.0.2", "innerframes", "innerframes")
    lab.macsec("IA", "IB", "gray", "gray", "10.60.0.1/30", "10.60.0.2/30", "inner")
    for node in ("IA", "IB"):
        lab.run(["ip", "addr", "flush", "dev", "macsec0"], node)
        lab.run(["ip", "link", "add", "redbridge", "type", "bridge", "stp_state", "0"], node)
        for port in ["red", "macsec0"]:
            lab.run(["ip", "link", "set", port, "master", "redbridge"], node)
        lab.run(["ip", "link", "set", "redbridge", "up"], node)
    for node in ["OA", "OB", "FA", "FB"]:
        for family in ["INPUT", "OUTPUT", "FORWARD"]:
            lab.run(["iptables", "-P", family, "DROP"], node)
        for a, b in [("192.0.2.1", "192.0.3.1"), ("192.0.3.1", "192.0.2.1")]:
            hooks = ["FORWARD"] if node in ("FA", "FB") else ["INPUT", "OUTPUT"]
            for hook in hooks:
                lab.run(["iptables", "-A", hook, "-p", "esp", "-s", a, "-d", b, "-j", "ACCEPT"], node)
        if node in ("OA", "OB"):
            a, b = ("10.11.0.2", "10.21.0.2") if node == "OA" else ("10.21.0.2", "10.11.0.2")
            for hook, src, dst, direction in [("OUTPUT", a, b, "out"), ("INPUT", b, a, "in")]:
                lab.run(["iptables", "-A", hook, "-p", "udp", "-s", src, "-d", dst, "--sport", "1701",
                         "--dport", "1701", "-m", "policy", "--dir", direction, "--pol", "ipsec",
                         "--reqid", "200", "-j", "ACCEPT"], node)
    for node in ["HA", "IA", "OA", "OB", "IB", "HB"]:
        lab.run(["nft", "add", "table", "netdev", "tdn_trace"], node)
        if node.startswith("I"):
            ports = [("red", "0x88b5"), ("macsec0", "0x88b5"), ("gray", "0x88e5")]
        elif node.startswith("O"):
            ports = [("innerframes", "0x88e5"), ("l2tpeth0", "0x88e5")]
        else:
            ports = [("red", "0x88b5")]
        for port, ether in ports:
            for direction in ["ingress", "egress"]:
                chain = port + "_" + direction
                lab.run(["nft", "add", "chain", "netdev", "tdn_trace", chain,
                         "{", "type", "filter", "hook", direction, "device", port, "priority", "0", ";",
                         "policy", "drop", ";", "}"], node)
                lab.run(["nft", "add", "rule", "netdev", "tdn_trace", chain, "ether", "type", ether, "accept"], node)


def read_tables(lab):
    inventory = {}
    for node in [row["id"] for row in lab.nodes]:
        def read(*cmd):
            return lab.run(list(cmd), node).stdout
        tables = dict(ifaces=json.loads(read("ip", "-j", "-d", "link", "show")),
                      addresses=json.loads(read("ip", "-j", "-4", "address", "show")),
                      fib=json.loads(read("ip", "-j", "-4", "route", "show", "table", "all")),
                      rules=json.loads(read("ip", "-j", "-4", "rule", "show")),
                      netfilter=read("iptables-save", "-t", "filter"),
                      defaultTtl=int(read("sysctl", "-n", "net.ipv4.ip_default_ttl")))
        if node in ("IA", "IB"):
            tables["macsec"] = json.loads(read("ip", "-j", "macsec", "show"))
        if node in ("OA", "OB"):
            tables.update(xfrmPolicies=read("ip", "xfrm", "policy"), xfrmStates=read("ip", "xfrm", "state", "list", "nokeys"),
                          tunnels=read("ip", "l2tp", "show", "tunnel"), sessions=read("ip", "l2tp", "show", "session"))
        if not node.startswith("F"):
            tables["linkFilters"] = json.loads(read("nft", "-j", "list", "table", "netdev", "tdn_trace"))
            tables["linkFilterHooks"] = read("nft", "list", "table", "netdev", "tdn_trace")
        inventory[node] = tables
    return inventory


def capture(lab, tables):
    source = bytes.fromhex(next(d["address"] for d in tables["HA"]["ifaces"] if d["ifname"] == "red").replace(":", ""))
    dest = bytes.fromhex(next(d["address"] for d in tables["HB"]["ifaces"] if d["ifname"] == "red").replace(":", ""))
    frame = dest + source + bytes.fromhex("88b5") + b"tdn-fresh-untagged-" + secrets.token_bytes(48)
    records, receivers = {}, {}
    libc = ctypes.CDLL(None, use_errno=True)
    def enter(fd):
        if libc.setns(fd, 0) != 0:
            raise OSError(ctypes.get_errno(), "setns")
    with ExitStack() as stack:
        original = stack.enter_context(open("/proc/self/ns/net", "rb"))
        for node, device in tables.items():
            ns = stack.enter_context(open("/run/netns/" + lab.prefix + node, "rb"))
            enter(ns.fileno())
            try:
                for iface in device["ifaces"]:
                    port = iface["ifname"]
                    if port == "lo" or port in ("br0", "redbridge"):
                        continue
                    reader = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
                    reader.bind((port, 0))
                    reader.setblocking(False)
                    receivers[reader] = node + ":" + port
                    if (node, port) == ("HA", "red"):
                        sender = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW))
                        sender.bind((port, 0))
            finally:
                enter(original.fileno())
        start = time.time_ns()
        sender.send(frame)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            ready, _, _ = select.select(receivers, [], [], max(0, deadline - time.monotonic()))
            for reader in ready:
                raw, address = reader.recvfrom(65535)
                ether = raw[12:14]
                if raw == frame:
                    kind = "ethernet"
                elif ether == bytes.fromhex("88e5") and raw[:12] == frame[:12]:
                    kind = "macsec"
                elif ether == bytes.fromhex("0800") and raw[23] == 50 and raw[26:34] == socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.3.1"):
                    kind = "esp"
                else:
                    continue
                name = receivers[reader]
                if name in records and records[name]["wire"] != raw.hex():
                    raise ValueError(f"Two different test frames on {name}")
                records[name] = dict(kind=kind, wire=raw.hex(), packetType=address[2])
        if records.get("HB:red", {}).get("wire") != frame.hex():
            raise ValueError("The destination did not receive the exact source frame; observed " + ", ".join(sorted(records)))
    return {"sentUnixNs": start, "sourceFrame": frame.hex(), "frames": records}


def main():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Use unshare --mount --net --propagation private")
    if os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino:
        raise SystemExit("A private mount namespace is required for named test devices")
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run/netns"], check=True)
    with tempfile.TemporaryDirectory() as temporary:
        lab = Lab(temporary, "inner-macsec-outer-esp")
        lab.prefix = "tdnfresh-"
        try:
            configure(lab)
            tables = read_tables(lab)
            transfer = capture(lab, tables)
            print(json.dumps(dict(schema=1, captured=clock(), kernel=os.uname().release,
                                  backend="isolated-linux-netns", links=lab.links, devices=tables, transfer=transfer)))
        finally:
            for node in lab.nodes:
                subprocess.run(["ip", "netns", "del", lab.prefix + node["id"]], capture_output=True)


if __name__ == "__main__":
    main()
