"""Measure a missing route on an assigned Inner gateway in a registered Twinet replica."""

from datetime import datetime, timezone
from ipaddress import ip_interface, ip_network
import json
import secrets

from capture_stable import capture_stable
from delivery_lab import intended_pairs, ping
from scale.design import control_profile
from scale.observation_window import freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from scale.replacement_evidence import ipv4_routes_for, topology_endpoints, finish_trial
from supervisor_transport import call


CASE = "inner-missing-red-route"


def collect(study, network, case, trial):
    if case != CASE:
        raise ValueError("Unknown route experiment")
    plan = json.loads((study / "placement-plan.json").read_bytes())
    target = plan["cells"][network + "/" + case]
    variant, anchor = target["control_variant"], target["anchor"]
    profile = control_profile(network, variant)
    spec = profile["topology"]
    dev, peer = topology_endpoints(spec, case, anchor)
    remote_net = ip_network(dev["tunnel"]["remote_ts"])
    if dev.get("tunnels"):
        remote_net = ip_network(str(remote_net.network_address + 2) + "/32")
    destinations = [(a, b, addr) for a, b, addr in intended_pairs(profile)
                    if ip_interface(addr).ip in remote_net]
    if len(destinations) != 1:
        raise ValueError("The registered Red subnet must have one intended test host")
    source, destination, address = destinations[0]
    trial.mkdir(parents=True, exist_ok=False)
    operator = trial / "operator"
    operator.mkdir()

    def command(args, *, check=True):
        result = call(profile["worker"], ["sudo", "-n", *args], data=None, timeout=45)
        if check and result.returncode:
            raise ValueError(result.stderr.decode(errors="replace")[-640:])
        return result

    def inside(args, *, check=True):
        return command(["docker", "exec", anchor, *args], check=check)

    design = command(["cat", "/var/tmp/tdn-scale-study/" + network + "/spec.json"])
    if json.loads(design.stdout) != spec:
        raise ValueError("The current worker does not match the registered control")
    container = command(["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", anchor])
    if container.stdout.strip() != b"none":
        raise ValueError("The Inner gateway must belong to the disconnected Twinet replica")

    def routes():
        return json.loads(inside(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout)

    def measure(stage):
        rows = routes()
        lookup = inside(["ip", "-j", "-4", "route", "get", address], check=False)
        deliveries = ping(profile)
        matching = [r for r in deliveries if (r["source"], r["destination"]) == (source, destination)]
        if len(matching) != 1:
            raise ValueError("Missing or duplicated delivery observation")
        other_red_net = {r["source"] for r in deliveries if r["source"] not in {source, destination}
                         and r["destination"] not in {source, destination} and r["delivered"]}
        gateways = [anchor, peer["id"]]
        gateways.extend(d["id"] for d in spec["devices"] if d["role"] == "outer")
        installed = {}
        for gateway in gateways:
            current = command(["docker", "exec", gateway, "swanctl", "--list-sas", "--raw"])
            installed[gateway] = b"state=INSTALLED" in current.stdout and b"state=ESTABLISHED" in current.stdout
        record = dict(utc=datetime.now(timezone.utc).isoformat(), case=case, anchor=anchor, peer=peer["id"],
                      remote_subnet=str(remote_net), routes4=rows, lookup_succeeded=lookup.returncode == 0,
                      lookup=lookup.stdout.decode(), lookup_error=lookup.stderr.decode(), installed=installed,
                      intended_delivered=matching[0]["delivered"], other_intended_delivered=bool(other_red_net),
                      tunnels_established=all(installed.values()), deliveries=deliveries)
        path = operator / (stage + ".json")
        write_new(path, record)
        wanted = stage in {"before", "restored"}
        if (len(ipv4_routes_for(rows, remote_net)) != int(wanted) or record["lookup_succeeded"] != wanted
                or record["intended_delivered"] != wanted or not other_red_net or not all(installed.values())):
            raise ValueError("Independent route, delivery or tunnel check failed at " + stage)
        return path

    measure("before")
    route, = ipv4_routes_for(routes(), remote_net)
    declared, = [r for r in dev["routes"] if r["prefix"] == str(remote_net)]
    if (ip_network(route["dst"]) != remote_net or route["gateway"] != declared["via"] or
            route.get("table", "main") not in (254, "main") or route.get("protocol") != "static" or
            set(route) - {"dst", "gateway", "dev", "protocol", "flags", "metric", "table"}):
        raise ValueError("Selected route differs from the declared static route")
    args = [str(remote_net), "via", route["gateway"], "dev", route["dev"], "proto", "static"]
    if "metric" in route:
        args += ["metric", str(route["metric"])]
    watchdog = "tdn-restore-red-route-" + secrets.token_hex(6)
    command(["systemd-run", "--quiet", "--unit", watchdog, "--on-active=60m", "/usr/bin/docker", "exec",
             anchor, "ip", "route", "add", *args])
    try:
        inside(["ip", "route", "del", *args])
        prior = measure("confirmed-before-capture")

        def capture():
            if not capture_stable(profile, trial / "capture")["converged"]:
                raise ValueError("The network did not settle after the route was removed")

        freeze_then_confirm(trial / "capture", BACKGROUND_PLAN, capture, lambda: measure("during"),
                            prior_observation=prior)
    finally:
        if not ipv4_routes_for(routes(), remote_net):
            inside(["ip", "route", "add", *args])
        if ipv4_routes_for(routes(), remote_net) != [route]:
            raise ValueError("Could not verify restoration of the original route")
        command(["systemctl", "stop", watchdog + ".timer"])
    measure("restored")
    return finish_trial(study, network, case, trial)
