#!/usr/bin/env python3
"""Draw assets/architecture-{light,dark}.svg, the diagram of the README."""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "assets"
THEMES = {
    "light": dict(ink="#1f2328", soft="#59636e", line="#8c959f", box="#ffffff", edge="#d1d9e0",
                  zone="#f6f8fa", ai="#9a3412", aibox="#fff7ed", safe="#1a7f37", safebox="#f0fdf4"),
    "dark": dict(ink="#e6edf3", soft="#9198a1", line="#656c76", box="#151b23", edge="#3d444d",
                 zone="#0f141b", ai="#fb923c", aibox="#2a1a10", safe="#3fb950", safebox="#10231a"),
}
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif"


def draw(c):
    s = []

    def text(x, y, t, size=14, color="ink", weight=400, anchor="middle"):
        s.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{c[color]}" font-weight="{weight}" text-anchor="{anchor}">{t}</text>')

    def box(x, y, w, h, title, lines=(), edge="edge", fill="box"):
        s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{c[fill]}" stroke="{c[edge]}" stroke-width="1.5"/>')
        top = y + h / 2 - len(lines) * 9 + 5
        text(x + w / 2, top, title, 15, weight=600)
        for i, line in enumerate(lines):
            text(x + w / 2, top + 19 + i * 17, line, 12.5, "soft")

    def arrow(points, dashed=False):
        d = "M" + " L".join(f"{x} {y}" for x, y in points)
        dash = ' stroke-dasharray="4 4"' if dashed else ""
        s.append(f'<path d="{d}" fill="none" stroke="{c["line"]}" stroke-width="1.5" marker-end="url(#a)"{dash}/>')

    def zone(x, y, w, h, label, color):
        s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{c["zone"]}" stroke="{c[color]}" stroke-opacity=".45" stroke-dasharray="5 5"/>')
        text(x + 16, y + 25, label, 12.5, color, 600, "start")

    zone(170, 20, 530, 300, "Reads attacker-controlled text, cannot act", "ai")
    zone(730, 20, 250, 300, "Deterministic code, decides", "safe")

    box(16, 175, 120, 84, "Wazuh", ["alerts,", "level 10+"])
    box(190, 175, 140, 84, "Normalize", ["validate IPs,", "deduplicate"])
    box(365, 175, 140, 84, "Enrich", ["threat score", "0 to 100"])
    box(540, 175, 140, 84, "Claude", ["verdict and", "proposals, JSON"], "ai", "aibox")
    box(750, 62, 210, 84, "Response policy", ["targets must exist", "in the alert"], "safe", "safebox")
    box(750, 205, 210, 84, "Guardrails", ["protected hosts, hourly cap,", "public IPs only"], "safe", "safebox")
    for i, name in enumerate(("AbuseIPDB", "VirusTotal", "24 h of history")):
        x = 310 + i * 85
        s.append(f'<rect x="{x}" y="70" width="80" height="34" rx="5" fill="{c["box"]}" stroke="{c["edge"]}"/>')
        text(x + 40, 91, name, 11, "soft")
        arrow([(x + 40, 104), (x + 40, 138), (435, 138), (435, 172)] if i != 1 else [(x + 40, 104), (435, 172)])
    arrow([(136, 217), (187, 217)])
    arrow([(330, 217), (362, 217)])
    arrow([(505, 217), (537, 217)])
    arrow([(680, 217), (709, 217), (709, 104), (747, 104)])
    arrow([(855, 146), (855, 202)])
    text(864, 179, "auto", 12, "soft", anchor="start")

    box(1030, 62, 154, 62, "OPNsense", ["block, quarantine"])
    box(1030, 139, 154, 62, "Wazuh agent", ["drop IP, lock account"])
    box(1030, 216, 154, 62, "AdGuard Home", ["block domain"])
    s.append(f'<path d="M960 247 H1005 M1005 93 V247" fill="none" stroke="{c["line"]}" stroke-width="1.5"/>')
    for y in (93, 170, 247):
        arrow([(1005, y), (1027, y)])

    box(540, 360, 140, 62, "Email report", ["every incident"])
    box(750, 360, 210, 62, "Human approval", ["one-time code and form"])
    arrow([(770, 146), (770, 172), (721, 172), (721, 391), (683, 391)])
    arrow([(680, 405), (747, 405)])
    arrow([(855, 360), (855, 292)])
    text(864, 341, "approved", 12, "soft", anchor="start")

    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 440" font-family="{FONT}" role="img" '
            'aria-label="Alert path: Wazuh, normalization, enrichment, Claude, response policy, guardrails, then OPNsense, Wazuh agents or AdGuard. Reports go out by email and sensitive actions wait for human approval.">'
            f'<defs><marker id="a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10z" fill="{c["line"]}"/></marker></defs>'
            + "\n".join(s) + "</svg>\n")


for name, colors in THEMES.items():
    (OUT / f"architecture-{name}.svg").write_text(draw(colors))
