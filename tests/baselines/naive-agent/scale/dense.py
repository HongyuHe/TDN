"""Build a fixed-device topology with active host routes and disjoint protected services."""

from copy import deepcopy
from ipaddress import ip_address, ip_network
import json
from pathlib import Path

from scale.profiles import PROFILE_DIR, generate_topology


NAME = "10xLevels-Dense"
SERVICES = 64
HOSTS_PER_SERVICE = 8


def topology():
    spec = generate_topology(NAME)
    nodes = {d["id"]: d for d in spec["devices"]}
    for site, near, far in (("A", 1, 2), ("B", 2, 1)):
        gf, gr, outer = (nodes[f"XE_{kind}_{site}{'1' if kind == 'O' else ''}"]
                         for kind in ("GF", "GR", "O"))
        gf["boundary_flows"] = []
        gf["routes"] = []
        gr["routes"] = []
        outer["routes"] = [r for r in outer["routes"] if not r["prefix"].startswith(f"10.{near * 100}.")]
        outer["tunnel"]["flows"] = []
        for level in range(1, 21):
            host, gateway = (nodes[f"XE_{kind}_{site}{level}"] for kind in ("R", "I"))
            local = ip_network(f"10.{near}.{4 * level}.0/22")
            remote = ip_network(f"10.{far}.{4 * level}.0/22")
            host["interfaces"][0]["address"] = str(local.network_address + 10) + "/22"
            gateway["interfaces"][0]["address"] = str(local.network_address + 1) + "/22"
            host["routes"] = [{"prefix": "0.0.0.0/0", "via": str(local.network_address + 1)}]
            host["additional_addresses"] = [
                {"interface": "red", "address": str(local.network_address + i) + "/32"}
                for i in range(8, 520) if i != 10]
            gateway["additional_addresses"] = [
                {"interface": "gray", "address": f"10.{near * 100}.{level}.{2 + i}/32"}
                for i in range(1, SERVICES)]
            gateway["red_enclave_prefix"] = str(local)
            gateway["routes"] = [
                {"prefix": str(remote.network_address + i) + "/32", "via": f"10.{near * 100}.{level}.254"}
                for i in range(8, 520)]
            gateway["routes"] += [
                {"prefix": f"10.{near * 100}.{j}.0/24", "via": f"10.{near * 100}.{level}.254"}
                for j in range(1, 21) if j != level]
            services = []
            for slot in range(SERVICES):
                tunnel = deepcopy(gateway["tunnel"])
                tunnel.update(local=f"10.{near * 100}.{level}.{2 + slot}",
                              remote=f"10.{far * 100}.{level}.{2 + slot}",
                              local_ts=str(local.network_address + 8 * (slot + 1)) + "/29",
                              remote_ts=str(remote.network_address + 8 * (slot + 1)) + "/29",
                              reqid=100 + level if slot == 0 else 10000 + 100 * level + slot,
                              connection="msc" if slot == 0 else f"msc{slot + 1}",
                              child="protected" if slot == 0 else f"protected{slot + 1}")
                services.append(tunnel)
                gateway["routes"].append({"prefix": tunnel["remote"] + "/32", "via": f"10.{near * 100}.{level}.254"})
                gf["routes"].append({"prefix": tunnel["remote"] + "/32", "via": f"10.{near * 100 + 20}.{level}.1"})
                gr["routes"].extend([
                    {"prefix": tunnel["local"] + "/32", "via": f"10.{near * 100 + 20}.{level}.254"},
                    {"prefix": tunnel["remote"] + "/32", "via": f"10.{near * 100 + 10}.{level}.1"}])
                outer["routes"].append({"prefix": tunnel["local"] + "/32", "via": f"10.{near * 100 + 10}.{level}.254"})
                outer["tunnel"]["flows"].append({
                    "inside": "gray" if level == 1 else f"gray{level}",
                    "local": tunnel["local"] + "/32", "remote": tunnel["remote"] + "/32"})
                for incoming, outgoing, source, destination in (
                    (f"s{level}", f"g{level}", tunnel["local"], tunnel["remote"]),
                    (f"g{level}", f"s{level}", tunnel["remote"], tunnel["local"])):
                    gf["boundary_flows"].append({"ingress": incoming, "egress": outgoing,
                                                  "source": source + "/32", "destination": destination + "/32"})
            gateway["tunnel"] = services[0]
            gateway["tunnels"] = services
    return spec


def summary(spec):
    return {"devices": len(spec["devices"]), "links": len(spec["links"]), "levels": 20,
            "red_addresses_per_host": SERVICES * HOSTS_PER_SERVICE,
            "inner_tunnels_per_gateway": SERVICES,
            "inner_tunnel_pairs": SERVICES * 20,
            "declared_routes": sum(len(d.get("routes", [])) for d in spec["devices"]),
            "gray_firewall_forward_rules_per_device": SERVICES * 20 * 4,
            "outer_forward_rules_per_device": SERVICES * 20 * 4,
            "inner_forward_rules_per_device": SERVICES * HOSTS_PER_SERVICE * 8}


if __name__ == "__main__":
    spec = topology()
    path = PROFILE_DIR / "scale" / (NAME + ".json")
    path.write_text(json.dumps(spec, indent=2) + "\n")
    print(json.dumps({"profile": str(path), **summary(spec)}, indent=2))
