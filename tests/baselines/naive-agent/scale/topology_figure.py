"""Draw the repeated physical layout and separate management connections from a profile."""

from argparse import ArgumentParser
from collections import Counter
from html import escape
from pathlib import Path

from scale.profiles import profile


def diagram(name, spec=None):
    spec = profile(name)["topology"] if spec is None else spec
    devices = {d["id"]: d for d in spec["devices"]}
    levels = len({d["level"] for d in devices.values() if d["role"] == "inner"})
    branches = sum(d['role']=='outer' and d.get('site')=='A' for d in devices.values())
    inner_count = levels * branches
    for site in ("A", "B"):
        counts = Counter(d["role"] for d in devices.values() if d.get("site") == site)
        expected = {"host": inner_count, "inner": inner_count, "gray-firewall": branches, "transport": branches,
                    "switch": branches * (2 * levels + 1), "outer": branches, "firewall": branches, "admin": branches * (levels + 1)}
        if dict(counts) != expected:
            raise ValueError("The drawing requires matching branch layouts at both sites")
    if len(spec["links"]) != branches * (14 * levels + 12):
        raise ValueError("The profile has connections outside the displayed layout")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" class="network-topology" viewBox="0 0 1320 665" role="img" aria-labelledby="title desc">',
           f'<title id="title">{escape(name)}: two sites and their shared Black transport</title>',
           f'<desc id="desc">Each site has {branches} repeated device groups, each serving {levels} security levels. Each group contains one Gray firewall, Gray router, Outer gateway and Outer firewall. Every Inner has a separate management network.</desc>',
           '<style>.network-topology text{font-family:Arial,sans-serif;fill:#17253b}.network-topology .label{font-size:15px;font-weight:600}.network-topology .small{font-size:13px;fill:#52627a}.network-topology .site{font-size:21px;font-weight:700}.network-topology .cable{stroke:#697d96;stroke-width:2;fill:none}.network-topology .management{stroke:#8c6ca9;stroke-width:1.8;stroke-dasharray:5 4;fill:none}</style>',
           '<rect width="1320" height="665" fill="#fff"/>']

    def text(x, y, value, css="small", anchor="middle"):
        out.append(f'<text x="{x}" y="{y}" class="{css}" text-anchor="{anchor}">{escape(str(value))}</text>')

    def box(identity, x, y, title, subtitle, fill, stroke):
        out.append(f'<g id="{identity}"><title>{escape(title)}: {escape(subtitle)}</title><rect x="{x-57}" y="{y-29}" width="114" height="58" rx="11" fill="{fill}" stroke="{stroke}" stroke-width="1.8"/>')
        text(x, y-3, title, "label")
        text(x, y+17, subtitle)
        out.append('</g>')

    for site, dy in (("A", 0), ("B", 330)):
        y = 110 + dy
        out.append(f'<g id="site-{site.lower()}"><rect x="18" y="25" width="1090" height="255" rx="19" fill="#f7f9fc" stroke="#dce4ef" transform="translate(0 {dy})"/>')
        text(42, 57 + dy, "Site " + site, "site", "start")
        text(1084, 57 + dy, f"{levels} security levels · {branches*(5*levels+6)} devices", anchor="end")
        positions = [100, 255, 410, 565, 720, 875, 1030]
        for index, (left, right) in enumerate(zip(positions, positions[1:])):
            count = inner_count if index < 5 else branches
            offsets = (-4, 4) if count == 2 else (-5, 0, 5) if count > 2 else (0,)
            for delta in offsets:
                out.append(f'<path class="cable" d="M{left+57} {y+delta}H{right-57}"/>')
            if count > 1:
                text((left+right)/2, y-13, f"×{count}")
        nodes = [
            ("red", "Red host", f"{inner_count} hosts", "#fff0f3", "#c8466c"),
            ("inner", "Inner VPN", f"{inner_count} gateways", "#e9f3ff", "#4788ba"),
            ("gray-firewall", "Gray firewall", f"{branches} shared device{'s' if branches != 1 else ''}", "#fff4da", "#b48625"),
            ("gray-router", "Gray router", f"{branches} shared device{'s' if branches != 1 else ''}", "#edf1f6", "#73849b"),
            ("gray-switch", "Gray switch", f"{inner_count} switches", "#edf1f6", "#73849b"),
            ("outer", "Outer VPN", f"{branches} shared gateway{'s' if branches != 1 else ''}", "#e1f6f2", "#178a84"),
            ("outer-firewall", "Outer firewall", f"{branches} shared device{'s' if branches != 1 else ''}", "#ffefdf", "#bd752b")]
        for x, (key, title, subtitle, fill, stroke) in zip(positions, nodes):
            box(f"{site.lower()}-{key}", x, y, title, subtitle, fill, stroke)
        out.append(f'<path class="management" d="M255 {y+29}V{195+dy}"/>')
        out.append(f'<path class="management" d="M410 {y+29}V{165+dy}H1030V{y+29}M875 {y+29}V{165+dy}M815 {165+dy}V{195+dy}"/>')
        out.append(f'<rect x="90" y="{195+dy}" width="330" height="54" rx="10" fill="#f4eef9" stroke="#ad98c2"/>')
        text(255, 216+dy, f"{inner_count} separate Inner management networks", "label")
        text(255, 236+dy, f"{inner_count} admin hosts + {inner_count} management switches")
        out.append(f'<rect x="590" y="{195+dy}" width="450" height="54" rx="10" fill="#f4eef9" stroke="#ad98c2"/>')
        text(815, 216+dy, f"{branches} shared Gray management network{'s' if branches != 1 else ''}", "label")
        text(815, 236+dy, f"{branches} admin host{'s' if branches != 1 else ''} + {branches} management {'switches' if branches != 1 else 'switch'}")
        out.append('</g>')
    out.append('<path class="cable" d="M1087 110H1133V292H1150M1087 440H1133V328H1150"/>')
    out.append('<g id="black-transport"><rect x="1150" y="273" width="150" height="74" rx="14" fill="#e8edf4" stroke="#344963" stroke-width="2"/>')
    text(1225, 300, "Black transport", "label")
    text(1225, 324, "1 shared router")
    out.append('</g>')
    text(660, 642, f"{len(devices)} devices · {len(spec['links'])} links. Parallel lines summarize distinct connections; dashed lines show management connections.")
    out.append('</svg>')
    return "\n".join(out)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("network", choices=("Base", "10xDevices", "10xLevels", "10xLevels-Dense"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(diagram(args.network))
