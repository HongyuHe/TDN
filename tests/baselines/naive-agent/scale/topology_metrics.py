"""Count observed devices, routing entries and firewall rules for the report."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median


def metrics(native):
    path = native / "snapshot.json"
    data = json.loads(path.read_bytes())
    roles = {row["id"]: row["role"] for row in data["devices"]}
    main_routes = Counter(row["device_id"] for row in data["routes"]
                          if row["family"] == 4 and row["table"] in ("main", 254))
    local_routes = Counter(row["device_id"] for row in data["routes"]
                           if row["family"] == 4 and row["table"] in ("local", 255))
    chains = defaultdict(dict)
    for row in data["filters"]:
        if row["family"] == 4 and row["table"] == "filter":
            chains[row["device_id"]][row["chain"]] = len(row["ordered_rules"])
    devices = [{"device": device, "role": role, "main_ipv4_routes": main_routes[device],
                "local_ipv4_routes": local_routes[device], "ipv4_filter_rules": chains[device]}
               for device, role in roles.items()]
    per_role = {}
    for role in sorted(set(roles.values())):
        rows = [row for row in devices if row["role"] == role]
        columns = {"main_ipv4_routes": [row["main_ipv4_routes"] for row in rows]}
        for chain in ("INPUT", "FORWARD", "OUTPUT"):
            columns[chain] = [row["ipv4_filter_rules"].get(chain, 0) for row in rows]
        per_role[role] = {name: {"min": min(values), "median": median(values), "max": max(values),
                                 "total": sum(values)} for name, values in columns.items()}
    return {"snapshot": str(path.resolve()), "snapshot_sha256": sha256(path.read_bytes()).hexdigest(),
            "devices": len(devices), "roles": dict(Counter(roles.values())),
            "main_ipv4_routes": sum(main_routes.values()), "local_ipv4_routes": sum(local_routes.values()),
            "ipv4_filter_rules": sum(sum(row.values()) for row in chains.values()),
            "per_role": per_role, "per_device": devices}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(json.dumps(metrics(args.native), indent=2) + "\n")
