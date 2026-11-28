"""Observe ordinary test traffic on a private Ethernet pair inside Linux network namespaces."""
import contextlib
import errno
import json
import os
import secrets
import socket
import subprocess
import time


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


@contextlib.contextmanager
def ethernet_pair():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Run with unshare --net")
    with subprocess.Popen(["unshare", "--net", "sleep", "120"]) as child:
        try:
            for _ in range(200):
                if os.stat(f"/proc/{child.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                    break
                time.sleep(0.01)
            else:
                raise RuntimeError("The peer namespace did not start")
            peer = ["nsenter", "-t", str(child.pid), "-n"]
            command("ip", "link", "add", "dpA", "type", "veth", "peer", "name", "dpB")
            command("ip", "link", "set", "dpB", "netns", str(child.pid))
            for prefix, name, address in [([], "dpA", "10.20.0.1/24"), (peer, "dpB", "10.20.0.2/24")]:
                command(*prefix, "ip", "link", "set", "lo", "up")
                command(*prefix, "ip", "addr", "add", address, "dev", name)
                command(*prefix, "ip", "link", "set", name, "up")
            mac = json.loads(command(*peer, "ip", "-j", "link", "show", "dpB"))[0]["address"]
            command("ip", "neigh", "replace", "10.20.0.2", "lladdr", mac, "nud", "permanent", "dev", "dpA")
            yield peer, mac
        finally:
            child.terminate()


def observe_egress(payload, destination):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as observer:
        observer.bind(("dpA", 0))
        observer.settimeout(0.35)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as transmitter:
            try:
                transmitter.sendto(payload, (destination, 31001))
            except OSError as error:
                if error.errno not in (errno.EAGAIN, errno.EPERM, errno.ENOKEY):
                    raise
        deadline = time.monotonic() + 0.35
        while time.monotonic() < deadline:
            try:
                wire, address = observer.recvfrom(4096)
            except TimeoutError:
                break
            if address[2] != socket.PACKET_OUTGOING or len(wire) < 42:
                continue
            ether_type = int.from_bytes(wire[12:14], "big")
            if ether_type == 0x88E5:
                return {"action": "macsec", "encrypted": bool(wire[14] & 8), "an": wire[14] & 3}
            if ether_type != 0x0800:
                continue
            offset = 14 + (wire[14] & 15) * 4
            if wire[23] == 50 and wire[30:34] == socket.inet_aton("10.20.0.2"):
                return {"action": "esp", "spi": int.from_bytes(wire[offset:offset+4], "big")}
            if wire[23] == 17:
                port = int.from_bytes(wire[offset+2:offset+4], "big")
                if port == 1702 and payload in wire[offset+8:]:
                    return {"action": "l2tp", "session": int.from_bytes(wire[offset+12:offset+16], "big")}
                if port == 31001 and wire[offset+8:] == payload:
                    return {"action": "udp"}
        return None


def ipsec():
    command("ip", "addr", "add", "10.21.0.1/32", "dev", "lo")
    command("ip", "route", "add", "10.21.0.2/32", "via", "10.20.0.2", "dev", "dpA", "src", "10.21.0.1")
    observations = [observe_egress(b"tdn-route", "10.21.0.2")]
    command("ip", "xfrm", "policy", "add", "src", "10.21.0.1/32", "dst", "10.21.0.2/32",
            "dir", "out", "tmpl", "src", "10.20.0.1", "dst", "10.20.0.2", "proto", "esp",
            "mode", "tunnel", "reqid", "17")
    observations.append(observe_egress(b"tdn-no-installed-sa", "10.21.0.2"))
    command("ip", "xfrm", "state", "add", "src", "10.20.0.1", "dst", "10.20.0.2", "proto", "esp",
            "spi", "257", "mode", "tunnel", "reqid", "17", "aead", "rfc4106(gcm(aes))",
            "0x" + secrets.token_hex(20), "128")
    observations.append(observe_egress(b"tdn-installed-sa", "10.21.0.2"))
    return observations


def macsec(mac):
    results = []
    for index, (protect, encrypt, installed) in enumerate([
        (True, True, False), (True, True, True), (True, False, True), (False, False, False)
    ]):
        name = "dpM"
        command("ip", "link", "add", "link", "dpA", "name", name, "type", "macsec", "port", "3",
                "encrypt", "on" if encrypt else "off", "protect", "on" if protect else "off")
        try:
            if installed:
                command("ip", "macsec", "add", name, "tx", "sa", "0", "pn", "1", "on",
                        "key", "01", secrets.token_hex(16))
            command("ip", "addr", "add", "10.22.0.1/24", "dev", name)
            command("ip", "link", "set", name, "up")
            command("ip", "neigh", "replace", "10.22.0.2", "lladdr", mac, "nud", "permanent", "dev", name)
            result = observe_egress(f"tdn-macsec-{index}".encode(), "10.22.0.2")
        finally:
            command("ip", "link", "del", name)
        results.append(dict(protect=protect, encrypt=encrypt, installed=installed, observed=result))
    return results


def tunnel(mac):
    command("ip", "l2tp", "add", "tunnel", "tunnel_id", "51", "peer_tunnel_id", "52", "encap", "udp",
            "local", "10.20.0.1", "remote", "10.20.0.2", "udp_sport", "1701", "udp_dport", "1702")
    command("ip", "l2tp", "add", "session", "name", "dpT", "tunnel_id", "51", "session_id", "61", "peer_session_id", "62")
    command("ip", "link", "set", "dpT", "up")
    command("ip", "addr", "add", "10.23.0.1/24", "dev", "dpT")
    command("ip", "neigh", "replace", "10.23.0.2", "lladdr", mac, "nud", "permanent", "dev", "dpT")
    return observe_egress(b"tdn-l2tp", "10.23.0.2")


def bridge(peer):
    command("ip", "link", "add", "dpSink", "type", "veth", "peer", "name", "dpBridge")
    command("ip", "link", "set", "dpBridge", "netns", peer[2])
    command("ip", "link", "set", "dpSink", "up")
    command(*peer, "ip", "link", "add", "dpSwitch", "type", "bridge")
    command(*peer, "ip", "link", "set", "dpSwitch", "up")
    for iface in ["dpB", "dpBridge"]:
        command(*peer, "ip", "link", "set", iface, "master", "dpSwitch")
        command(*peer, "ip", "link", "set", iface, "up")
    def mac_bytes(iface):
        record, = json.loads(command("ip", "-j", "link", "show", iface))
        return bytes.fromhex(record["address"].replace(":", ""))
    frame = mac_bytes("dpSink") + mac_bytes("dpA") + bytes.fromhex("88b5") + bytes(range(46))
    observations = []
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sender, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5)) as receiver:
        sender.bind(("dpA", 0))
        receiver.bind(("dpSink", 0))
        receiver.settimeout(0.4)
        for deny in [None, "ingress", "egress"]:
            command(*peer, "ebtables", "-F", "FORWARD")
            if deny is not None:
                selector = ["-i", "dpB"] if deny == "ingress" else ["-o", "dpBridge"]
                command(*peer, "ebtables", "-A", "FORWARD", *selector, "-p", "0x88b5", "-j", "DROP")
            sender.send(frame)
            try:
                received = receiver.recv(4096) == frame
            except TimeoutError:
                received = False
            observations.append({"deny": deny, "delivered": received})
    return {"header": list(frame[:14]), "payload": list(frame[14:]), "observed": observations}


def main():
    with ethernet_pair() as (peer, mac):
        print(json.dumps({"kernel": os.uname().release, "ipsec": ipsec(), "macsec": macsec(mac), "tunnel": tunnel(mac),
                          "bridge": bridge(peer)}))


if __name__ == "__main__":
    main()
