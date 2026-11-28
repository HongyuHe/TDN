"""Observe Linux routing and packet filtering inside a fresh network namespace."""
import errno
import ipaddress
import json
import os
import random
import socket
import subprocess
import sys


def command(*args):
    return subprocess.check_output(args, text=True)


def route_cases(rng, count):
    interfaces = ["dp0", "dp1", "dp2"]
    for name in interfaces:
        command("ip", "link", "add", name, "type", "dummy")
        command("ip", "link", "set", name, "up")
    entries = [
        ("10.0.0.0/8", 0, 10),
        ("10.1.0.0/16", 1, 50),
        ("10.1.0.0/16", 2, 5),
        ("10.1.2.0/24", 1, 100),
    ]
    for prefix, iface, metric in entries:
        command("ip", "route", "add", prefix, "dev", interfaces[iface], "metric", str(metric))
    destinations = ["10.2.0.4", "10.1.1.23", "10.1.2.90", "11.0.0.1"]
    for _ in range(count):
        prefix = ipaddress.ip_network(rng.choice([row[0] for row in entries]))
        destinations.append(str(prefix.network_address + rng.randrange(1, prefix.num_addresses - 1)))
    observed = []
    for address in destinations:
        result = subprocess.run(["ip", "-j", "route", "get", address], capture_output=True, text=True)
        if result.returncode:
            if "Network is unreachable" not in result.stderr:
                raise RuntimeError(result.stderr)
            observed.append(None)
        else:
            observed.append(interfaces.index(json.loads(result.stdout)[0]["dev"]))
    return {"table": entries, "destinations": destinations, "observed": observed}


def acl_cases(rng, count):
    cases = []
    ports = [31001, 31002, 31003]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for _ in range(count):
            rules = [(rng.choice(ports), rng.choice(["allow", "deny"])) for _ in range(rng.randrange(5))]
            default = rng.choice(["allow", "deny"])
            command("iptables", "-F", "OUTPUT")
            command("iptables", "-P", "OUTPUT", "ACCEPT" if default == "allow" else "DROP")
            for port, verdict in rules:
                command("iptables", "-A", "OUTPUT", "-p", "udp", "--dport", str(port),
                        "-j", "ACCEPT" if verdict == "allow" else "DROP")
            for port in ports:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
                    listener.bind(("127.0.0.1", port))
                    listener.settimeout(0.15)
                    try:
                        sender.sendto(b"tdn-datapath", listener.getsockname())
                        received = listener.recv(64) == b"tdn-datapath"
                    except TimeoutError:
                        received = False
                    except OSError as error:
                        if error.errno != errno.EPERM:
                            raise
                        received = False
                cases.append({"rules": rules, "default": default, "port": port, "received": received})
    return cases


def main(seed=7321, count=48):
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Start the reference inside an isolated network namespace with unshare --net")
    command("ip", "link", "set", "lo", "up")
    rng = random.Random(seed)
    dataset = {"kernel": os.uname().release, "seed": seed,
               "routes": route_cases(rng, count), "acl": acl_cases(rng, count)}
    json.dump(dataset, sys.stdout)


if __name__ == "__main__":
    main(*(int(value) for value in sys.argv[1:]))
