"""Glass SVG view of supplied engine edges; no attack inference in this module."""

from html import escape

import networkx as nx

ICONS = {
    "internet": '<circle cx="24" cy="24" r="18"/><ellipse cx="24" cy="24" rx="8" ry="18"/><path d="M6 24h36M10 13h28M10 35h28"/>',
    "server": '<rect x="8" y="7" width="32" height="10" rx="3"/><rect x="8" y="19" width="32" height="10" rx="3"/><rect x="8" y="31" width="32" height="10" rx="3"/><path d="M13 12h1m-1 12h1m-1 12h1M21 12h13M21 24h13M21 36h13"/>',
    "database": '<ellipse cx="24" cy="10" rx="16" ry="6"/><path d="M8 10v26c0 8 32 8 32 0V10M8 23c0 8 32 8 32 0"/>',
    "workstation": '<rect x="5" y="7" width="38" height="27" rx="4"/><path d="M24 34v8M15 42h18"/>',
}


def _rects_overlap(a, b):
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw + 6 and ax + aw + 6 > bx and ay < by + bh + 4 and ay + ah + 4 > by


def glass_svg(assets, edges, *, entries=(), targets=(), names=None):
    """Lay out arbitrary directed graphs, including cycles, without adding edges."""
    names = names or {}
    by_id = {a["asset_id"]: a for a in assets}
    ids = set(by_id) | set(entries)
    graph = nx.DiGraph()
    graph.add_nodes_from(ids)
    graph.add_edges_from((e["source"], e["target"]) for e in edges)
    condensation = nx.condensation(graph)
    levels = {}
    for group in nx.topological_sort(condensation):
        levels[group] = max((levels[p] + 1 for p in condensation.predecessors(group)), default=0)
    columns = {}
    for aid in sorted(graph):
        level = levels[condensation.graph["mapping"][aid]]
        columns.setdefault(level, []).append(aid)

    max_col_size = max((len(v) for v in columns.values()), default=1)
    max_label_len = max((len(e.get("label", "")) for e in edges), default=12)
    max_badge_w = max(56, min(250, max_label_len * 7 + 24))
    col_step = max(250, min(360, 144 + max_badge_w + 34))
    row_step = 156 if max_col_size >= 4 else 145

    has_reverse = any(
        levels[condensation.graph["mapping"][e["source"]]]
        >= levels[condensation.graph["mapping"][e["target"]]]
        for e in edges
    )
    has_skip = any(
        levels[condensation.graph["mapping"][e["target"]]]
        - levels[condensation.graph["mapping"][e["source"]]]
        > 1
        for e in edges
    )
    extra_top = 48 if has_skip else 0
    height = max(180, max_col_size * row_step + 36 + extra_top)
    if has_reverse:
        height += 90
    width = max(900, len(columns) * col_step - (col_step - 180))
    pos = {}
    for level, members in columns.items():
        block_h = len(members) * row_step
        top_offset = extra_top + (height - extra_top - (90 if has_reverse else 0) - block_h) / 2
        for index, aid in enumerate(members):
            pos[aid] = (
                24 + level * col_step,
                top_offset + index * row_step + 22,
            )
    out = [
        f'<div class="rd-glass-graph"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" font-family="Arial, sans-serif" role="img" aria-label="Sơ đồ tài sản và đường nối từ dữ liệu đang xem"><defs><linearGradient id="nodeGlass" x2="1" y2="1"><stop stop-color="#ffffff" stop-opacity=".94"/><stop offset="1" stop-color="#edf5ff" stop-opacity=".65"/></linearGradient><linearGradient id="targetGlass" x2="1" y2="1"><stop stop-color="#f1fffd"/><stop offset="1" stop-color="#c7f9f1"/></linearGradient><filter id="glassShadow" x="-30%" y="-30%" width="160%" height="180%"><feDropShadow dx="0" dy="7" stdDeviation="8" flood-color="#8db5d4" flood-opacity=".22"/></filter></defs>'
    ]
    pair_totals = {}
    for edge in edges:
        pair_key = (edge["source"], edge["target"])
        pair_totals[pair_key] = pair_totals.get(pair_key, 0) + 1
    pair_seen = {}
    placed_badges = []

    for edge in edges:
        pair_key = (edge["source"], edge["target"])
        pair_idx = pair_seen.get(pair_key, 0)
        pair_seen[pair_key] = pair_idx + 1
        pair_offset = (pair_idx - (pair_totals[pair_key] - 1) / 2) * 30

        x, y = pos[edge["source"]]
        tx, ty = pos[edge["target"]]
        src_level = levels[condensation.graph["mapping"][edge["source"]]]
        dst_level = levels[condensation.graph["mapping"][edge["target"]]]
        reverse = tx <= x
        skip = dst_level - src_level > 1

        sx, sy = x + 144, y + 68 + pair_offset * 0.4
        ex, ey = tx - 7, ty + 68 + pair_offset * 0.4
        is_critical = (
            bool(edge.get("critical")) and not edge.get("blocked") and not edge.get("inactive")
        )
        is_attack = (
            bool(edge.get("attack")) and not edge.get("blocked") and not edge.get("inactive")
        )
        color = (
            "#df8e9c"
            if edge.get("blocked")
            else "#a9b6c9"
            if edge.get("inactive")
            else "#c93855"
            if is_critical
            else "#d97706"
            if is_attack
            else "#529fbe"
        )
        stroke_w = "3.2" if is_critical else "2.6"
        dash = 'stroke-dasharray="6 5"' if edge.get("blocked") or edge.get("inactive") else ""
        if reverse:
            sy = y + 120
            ey = ty + 120
            sx = x + 72
            ex = tx + 72
            arc = 50 + abs(pair_offset)
            path = f"M{sx},{sy} C{sx},{sy + arc} {ex},{ey + arc} {ex},{ey}"
            mid_x, mid_y = (sx + ex) / 2, max(sy, ey) + 22 + abs(pair_offset) * 0.5
        elif skip:
            arch_y = max(14, min(sy, ey) - 62 - abs(pair_offset) * 0.6)
            path = f"M{sx},{sy} C{sx + 70},{arch_y} {ex - 70},{arch_y} {ex},{ey}"
            mid_x, mid_y = (sx + ex) / 2, arch_y - 12
        else:
            ctrl_y1 = sy + pair_offset
            ctrl_y2 = ey + pair_offset
            path = f"M{sx},{sy} C{sx + 54},{ctrl_y1} {ex - 54},{ctrl_y2} {ex},{ey}"
            mid_x, mid_y = (sx + ex) / 2, (sy + ey) / 2 - 24 + pair_offset * 0.8

        label = edge["label"]
        badge_w = max(48, min(250, len(label) * 7 + 22))
        bx = max(8, min(width - badge_w - 8, mid_x - badge_w / 2))
        by = max(8, min(height - 32, mid_y - 12))
        candidate = (bx, by, badge_w, 25)
        for step in range(1, 9):
            if not any(_rects_overlap(candidate, prev) for prev in placed_badges):
                break
            delta = (28 * ((step + 1) // 2)) * (1 if step % 2 else -1)
            candidate = (bx, max(8, min(height - 32, by + delta)), badge_w, 25)
        bx, by = candidate[0], candidate[1]
        placed_badges.append(candidate)

        bg = (
            "#ffd6df"
            if is_critical and edge.get("finding")
            else "#ffedd5"
            if is_attack and edge.get("finding")
            else "#ffe2e8"
            if edge.get("finding")
            else "#d6faf5"
        )
        text_color = "#8e1c3a" if is_critical else "#9a3412" if is_attack else "#9c3653"
        tooltip = edge.get("tooltip") or edge["id"]
        out.append(
            f'<g data-edge="{escape(edge["id"], quote=True)}" data-critical="{str(is_critical).lower()}"><title>{escape(tooltip)}</title><path d="{path}" fill="none" stroke="{color}" stroke-width="{stroke_w}" {dash}/><path d="M{ex - 7},{ey - 5} L{ex},{ey} L{ex - 7},{ey + 5}" fill="none" stroke="{color}" stroke-width="{stroke_w}" stroke-linecap="round" stroke-linejoin="round"/><rect x="{bx}" y="{by}" width="{badge_w}" height="25" rx="12.5" fill="{bg}"/><text x="{bx + badge_w / 2}" y="{by + 17}" text-anchor="middle" fill="{text_color}" font-size="11.5" font-weight="{"700" if is_critical else "500"}">{escape(label)}</text></g>'
        )
    for aid, (x, y) in pos.items():
        asset = by_id.get(aid, {})
        kind = asset.get("asset_type", "")
        icon = (
            "internet"
            if aid in entries
            else "database"
            if "database" in kind
            else "workstation"
            if kind == "workstation"
            else "server"
        )
        color = "#078d91" if aid in targets else "#7569bd" if "application" in kind else "#236aaa"
        name = names.get(aid, asset.get("name", aid))
        if name == aid and asset:
            name = {
                "web": "Máy chủ web",
                "application": "Máy ứng dụng",
                "database": "Cơ sở dữ liệu",
                "web_server": "Máy chủ web",
                "application_server": "Máy ứng dụng",
                "database_server": "Cơ sở dữ liệu",
                "workstation": "Máy trạm",
            }.get(kind, name)
        words = name.split()
        lines = []
        line = ""
        for word in words:
            if len(line + " " + word) > 19 and line:
                lines.append(line)
                line = word
            else:
                line = (line + " " + word).strip()
        lines.append(line)
        fill = "targetGlass" if aid in targets else "nodeGlass"
        out.append(
            f'<g data-asset="{escape(aid, quote=True)}"><title>{escape(name)} · {escape(aid)}</title><rect x="{x}" y="{y}" width="144" height="126" rx="23" fill="url(#{fill})" stroke="white" stroke-width="1.6" filter="url(#glassShadow)"/><svg x="{x + 50}" y="{y + 20}" width="44" height="44" viewBox="0 0 48 48" fill="none" stroke="{color}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">{ICONS[icon]}</svg>'
        )
        for index, line in enumerate(lines):
            out.append(
                f'<text x="{x + 72}" y="{y + 90 + index * 16}" text-anchor="middle" font-size="13" font-weight="600" fill="#19294a">{escape(line)}</text>'
            )
        out.append("</g>")
    out.append("</svg></div>")
    return "".join(out)
