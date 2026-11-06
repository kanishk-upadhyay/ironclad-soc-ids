"""
Tactical Network Attack Topology Visualizer
Generates defense-grade SVG network topologies mapping internal military assets,
compromised forward terminals, and adversary command-and-control infrastructure.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple


def generate_topology_svg(flows: List[Dict[str, Any]], alerts: List[Dict[str, Any]]) -> str:
    """Renders a dynamic visual attack vector topology in pure SVG."""
    compromised_ips: Set[str] = {
        a["src_ip"] for a in alerts if a.get("src_ip", "").startswith("10.")
    }
    adversary_ips: Set[str] = {
        a["dst_ip"] for a in alerts if not a.get("dst_ip", "").startswith("10.")
    }
    # Also include scan source IPs
    for a in alerts:
        if not a.get("src_ip", "").startswith("10.") and not a.get("src_ip", "").startswith("127."):
            adversary_ips.add(a["src_ip"])

    # Categorize all active nodes
    gateways: Set[str] = set()
    internal_clients: Set[str] = set()

    for f in flows:
        for ip in [f.get("src_ip"), f.get("dst_ip")]:
            if not ip or ip.startswith("127.") or ip == "255.255.255.255":
                continue
            if ip in adversary_ips or ip in compromised_ips:
                continue
            if ip.startswith("10.0.") or ip == "10.10.5.20":
                gateways.add(ip)
            elif ip.startswith("10.") or ip.startswith("192.168."):
                internal_clients.add(ip)

    # Fallback default nodes if flow table is small
    if not gateways:
        gateways.add("10.0.0.1 (TOC DNS)")
    if not internal_clients and not compromised_ips:
        internal_clients.add("10.10.1.10 (Alpha Squad)")

    # Layout geometry
    width, height = 960, 360
    svg = [
        f'<svg width="100%" height="{height}" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
        f'style="background: linear-gradient(180deg, #070a12 0%, #0c101b 100%); border: 1px solid #1e293b; border-radius: 8px; box-shadow: 0 4px 20px rgba(0,0,0,0.5);">'
    ]

    # Grid background & glow filters
    svg.append("""
    <defs>
        <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M 24 0 L 0 0 0 24" fill="none" stroke="rgba(30, 41, 59, 0.4)" stroke-width="1"/>
        </pattern>
        <filter id="glow-red" x="-20%" y="-20%" width="140%" height="140%">
            <feDropShadow dx="0" dy="0" stdDeviation="4" flood-color="#ef4444" flood-opacity="0.8"/>
        </filter>
        <filter id="glow-cyan" x="-20%" y="-20%" width="140%" height="140%">
            <feDropShadow dx="0" dy="0" stdDeviation="4" flood-color="#06b6d4" flood-opacity="0.8"/>
        </filter>
        <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
        </marker>
        <marker id="arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#0284c7" />
        </marker>
    </defs>
    <rect width="100%" height="100%" fill="url(#grid)" />
    """)

    # Zone Headers
    svg.append(f'<text x="140" y="32" fill="#38bdf8" font-family="Chakra Petch, sans-serif" font-size="12" font-weight="700" text-anchor="middle" letter-spacing="1">ZONE A: SECURE TACTICAL GATEWAY</text>')
    svg.append(f'<text x="480" y="32" fill="#94a3b8" font-family="Chakra Petch, sans-serif" font-size="12" font-weight="700" text-anchor="middle" letter-spacing="1">ZONE B: FIELD SECTOR TERMINALS</text>')
    svg.append(f'<text x="820" y="32" fill="#f43f5e" font-family="Chakra Petch, sans-serif" font-size="12" font-weight="700" text-anchor="middle" letter-spacing="1">ZONE C: ADVERSARY INFRASTRUCTURE</text>')

    # Zone Separator lines
    svg.append(f'<line x1="280" y1="45" x2="280" y2="340" stroke="#1e293b" stroke-dasharray="4,4" />')
    svg.append(f'<line x1="680" y1="45" x2="680" y2="340" stroke="#1e293b" stroke-dasharray="4,4" />')

    # Position assignment
    node_coords: Dict[str, Tuple[int, int]] = {}

    # 1. Gateways (Left)
    gw_list = sorted(list(gateways))[:4]
    for idx, ip in enumerate(gw_list):
        y = int(80 + (idx + 0.5) * (240 / max(1, len(gw_list))))
        node_coords[ip] = (140, y)

    # 2. Internal Field Clients & Compromised Hosts (Center)
    client_nodes = sorted(list(internal_clients))[:3]
    comp_nodes = sorted(list(compromised_ips))[:3]
    all_center = comp_nodes + client_nodes
    if not all_center:
        all_center = ["10.10.1.10"]

    for idx, ip in enumerate(all_center):
        y = int(80 + (idx + 0.5) * (240 / max(1, len(all_center))))
        node_coords[ip] = (480, y)

    # 3. Adversary Nodes (Right)
    adv_list = sorted(list(adversary_ips))[:4]
    if not adv_list:
        adv_list = ["No External Ingress Detected"]
    for idx, ip in enumerate(adv_list):
        y = int(80 + (idx + 0.5) * (240 / max(1, len(adv_list))))
        node_coords[ip] = (820, y)

    # Draw Connecting Vectors
    # First draw attack vectors
    threat_pairs = set()
    for a in alerts:
        s_ip = a.get("src_ip")
        d_ip = a.get("dst_ip")
        if s_ip in node_coords and d_ip in node_coords:
            threat_pairs.add((s_ip, d_ip, a.get("mitre_technique", "T1071")))

    for s_ip, d_ip, tech in threat_pairs:
        x1, y1 = node_coords[s_ip]
        x2, y2 = node_coords[d_ip]
        ctrl_x = (x1 + x2) // 2
        ctrl_y = (y1 + y2) // 2 - 20
        svg.append(
            f'<path d="M {x1} {y1} Q {ctrl_x} {ctrl_y} {x2} {y2}" fill="none" stroke="#ef4444" stroke-width="2.5" '
            f'stroke-dasharray="6,4" marker-end="url(#arrow-red)" filter="url(#glow-red)" />'
        )
        svg.append(
            f'<text x="{ctrl_x}" y="{ctrl_y - 4}" fill="#fca5a5" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700" text-anchor="middle">'
            f'[{tech}]</text>'
        )

    # Draw benign communication links
    benign_count = 0
    for f in flows:
        if benign_count >= 5:
            break
        s_ip = f.get("src_ip")
        d_ip = f.get("dst_ip")
        if (s_ip, d_ip) not in threat_pairs and (d_ip, s_ip) not in threat_pairs:
            if s_ip in node_coords and d_ip in node_coords:
                x1, y1 = node_coords[s_ip]
                x2, y2 = node_coords[d_ip]
                svg.append(
                    f'<path d="M {x1} {y1} L {x2} {y2}" fill="none" stroke="#0284c7" stroke-width="1.2" '
                    f'stroke-opacity="0.35" marker-end="url(#arrow-blue)" />'
                )
                benign_count += 1

    # Render Nodes
    for ip, (x, y) in node_coords.items():
        is_comp = ip in compromised_ips
        is_adv = ip in adversary_ips
        is_gw = ip in gateways

        if is_adv:
            node_color = "#ef4444"
            ring_color = "#f87171"
            icon = "⚔️"
            tag = "C2 / SCANNER"
            filter_attr = 'filter="url(#glow-red)"'
        elif is_comp:
            node_color = "#f59e0b"
            ring_color = "#fbbf24"
            icon = "⚠️"
            tag = "COMPROMISED"
            filter_attr = 'filter="url(#glow-red)"'
        elif is_gw:
            node_color = "#0ea5e9"
            ring_color = "#38bdf8"
            icon = "🛡️"
            tag = "GATEWAY"
            filter_attr = 'filter="url(#glow-cyan)"'
        else:
            node_color = "#10b981"
            ring_color = "#34d399"
            icon = "💻"
            tag = "BENIGN"
            filter_attr = ""

        # Outer target ring
        svg.append(f'<circle cx="{x}" cy="{y}" r="18" fill="#0f172a" stroke="{ring_color}" stroke-width="2" {filter_attr} />')
        # Center icon
        svg.append(f'<text x="{x}" y="{y + 5}" font-size="12" text-anchor="middle">{icon}</text>')
        # Label IP
        svg.append(f'<text x="{x}" y="{y + 32}" fill="#f8fafc" font-family="JetBrains Mono, monospace" font-size="11" font-weight="600" text-anchor="middle">{ip}</text>')
        # Sub-badge
        svg.append(f'<text x="{x}" y="{y + 44}" fill="{node_color}" font-family="Chakra Petch, sans-serif" font-size="9" font-weight="700" text-anchor="middle">[{tag}]</text>')

    svg.append("</svg>")
    return "\n".join(svg)
