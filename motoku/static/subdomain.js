(function () {
    if (typeof d3 === 'undefined' || !window.__GRAPH_DATA) return;

    var data = window.__GRAPH_DATA;
    var mount = document.getElementById('subdomain-graph');
    if (!mount) return;

    var card = document.getElementById('sg-card');
    var stage = document.getElementById('sg-stage');
    var legend = document.getElementById('sg-legend');
    var panel = document.getElementById('sg-panel');
    var panelBody = document.getElementById('sg-panel-body');
    var searchInput = document.getElementById('sg-search');
    var searchCount = document.getElementById('sg-search-count');

    var FONT = 'Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif';
    var MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
    var BG = '#0b1016';
    var CARD_BG = '#0f151d';
    var ROW = 38;       // vertical distance between sibling rows
    var GAP = 64;       // horizontal gap between columns
    var MAX_LABEL = 44;
    var DURATION = 320;
    var MIN_READABLE = 0.75; // auto-fit never shrinks text below this; the user pans instead

    // One source of truth for every node type: colour, legend label, icon.
    var TYPES = {
        domain:    { color: '#34d399', label: 'Domain',    icon: 'bi-globe2' },
        subdomain: { color: '#38bdf8', label: 'Subdomain', icon: 'bi-diagram-3' },
        takeover:  { color: '#f43f5e', label: 'Takeover',  icon: 'bi-exclamation-octagon' },
        ip:        { color: '#fbbf24', label: 'IP (A)',    icon: 'bi-hdd-network' },
        cname:     { color: '#94a3b8', label: 'CNAME',     icon: 'bi-link-45deg' },
        mx:        { color: '#e879f9', label: 'MX',        icon: 'bi-envelope' },
        ns:        { color: '#a78bfa', label: 'NS',        icon: 'bi-hdd-stack' }
    };
    // Second tree level: the root's direct children are bucketed by type.
    var CATEGORIES = {
        subdomain: 'Subdomain', takeover: 'Subdomain', mx: 'Mail server', ns: 'Name server'
    };

    function edgeKind(e) {
        return String(e.kind || e.label || 'SUB').trim().split(' ')[0] || 'SUB';
    }

    function fullName(id) {
        return id.slice(id.indexOf(':') + 1);
    }

    function truncate(s) {
        return s.length > MAX_LABEL ? s.slice(0, MAX_LABEL - 1) + '…' : s;
    }

    // ── Graph (nodes/edges) → tree ──
    var gNodes = {};
    data.nodes.forEach(function (n) { gNodes[n.id] = n; });
    var adj = {};
    data.edges.forEach(function (e) {
        var kind = edgeKind(e), label = String(e.kind || e.label || '').trim() || kind;
        (adj[e.from] = adj[e.from] || []).push({ other: e.to, kind: kind, label: label, out: true });
        (adj[e.to] = adj[e.to] || []).push({ other: e.from, kind: kind, label: label, out: false });
    });

    var rootNode = data.nodes.find(function (n) { return n.group === 'domain'; });
    if (!rootNode) return;
    var domainName = fullName(rootNode.id);
    var all = [];

    function make(gid, type, parent, label, rel) {
        var o = {
            key: parent ? parent.key + '>' + (gid || label) : gid,
            gid: gid, type: type, parent: parent, rel: rel || '',
            full: gid ? fullName(gid) : label,
            label: truncate(label), kids: [], collapsed: false
        };
        if (parent) parent.kids.push(o);
        all.push(o);
        return o;
    }

    var tree = make(rootNode.id, 'domain', null, domainName);
    var cats = {};
    (adj[rootNode.id] || []).filter(function (l) { return l.out; }).forEach(function (l) {
        var n = gNodes[l.other];
        if (!n || !CATEGORIES[n.group]) return;
        var catName = CATEGORIES[n.group];
        if (!cats[catName]) {
            cats[catName] = make(null, 'group', tree, catName);
            cats[catName].ctype = n.group === 'takeover' ? 'subdomain' : n.group;
        }
        var isHost = n.group === 'subdomain' || n.group === 'takeover';
        var host = make(n.id, n.group, cats[catName], isHost ? (n.label || fullName(n.id)) : fullName(n.id), l.label);
        (adj[n.id] || []).filter(function (c) { return c.out; })
            .sort(function (a, b) { return (b.kind === 'CNAME') - (a.kind === 'CNAME'); })
            .forEach(function (c) {
                var cn = gNodes[c.other];
                if (cn) make(cn.id, cn.group, host, fullName(cn.id), c.label);
            });
    });
    // Takeover candidates first, then alphabetical.
    Object.keys(cats).forEach(function (k) {
        cats[k].kids.sort(function (a, b) {
            return (b.type === 'takeover') - (a.type === 'takeover') || a.full.localeCompare(b.full);
        });
    });

    var hostCount = cats.Subdomain ? cats.Subdomain.kids.length : 0;
    var expandedAll = hostCount <= 25;
    function setExpanded(open) {
        expandedAll = open;
        all.forEach(function (o) {
            if (o.type === 'subdomain' || o.type === 'takeover') o.collapsed = !open;
        });
    }
    setExpanded(expandedAll);

    // ── Filtering ──
    var counts = {};
    data.nodes.forEach(function (n) { counts[n.group] = (counts[n.group] || 0) + 1; });
    var active = {};
    Object.keys(TYPES).forEach(function (k) { active[k] = true; });

    function visibleKids(o) {
        return o.kids.filter(function (k) {
            if (k.type === 'group') return visibleKids(k).length > 0;
            return active[k.type];
        });
    }

    function colorOf(o) {
        return TYPES[o.type === 'group' ? o.ctype : o.type].color;
    }

    // ── Measuring ──
    var measureCtx = document.createElement('canvas').getContext('2d');
    function textWidth(text, font) {
        measureCtx.font = font;
        return measureCtx.measureText(text).width;
    }

    function fontOf(o) {
        if (o.type === 'domain') return { css: '600 15px ' + FONT, family: FONT, size: 15, weight: 600 };
        if (o.type === 'group') return { css: '600 12px ' + FONT, family: FONT, size: 12, weight: 600 };
        return { css: '400 12px ' + MONO, family: MONO, size: 12, weight: 400 };
    }

    function heightOf(o) {
        return o.type === 'domain' ? 42 : 28;
    }

    function badgeText(o, n) {
        return o.collapsed ? '+' + n : String(n);
    }

    function widthOf(o, n) {
        var w = (o.type === 'domain' ? 32 : 26) + textWidth(o.label, fontOf(o).css) + 12;
        if (o.type === 'takeover') w += textWidth('TAKEOVER', '700 9px ' + FONT) + 14;
        if (n) w += textWidth(badgeText(o, n), '700 10px ' + FONT) + 18;
        return Math.ceil(w);
    }

    // ── SVG scaffold ──
    var svg = d3.select(mount).append('svg')
        .attr('class', 'sg-svg')
        .attr('role', 'img')
        .attr('aria-label', 'Tree subdomain ' + domainName);
    var defs = svg.append('defs');
    defs.append('filter').attr('id', 'sg-blur-l').attr('x', '-50%').attr('y', '-50%').attr('width', '200%').attr('height', '200%')
        .append('feGaussianBlur').attr('stdDeviation', 9);
    defs.append('filter').attr('id', 'sg-blur-s').attr('x', '-100%').attr('y', '-100%').attr('width', '300%').attr('height', '300%')
        .append('feGaussianBlur').attr('stdDeviation', 2.5);

    var viewport = svg.append('g').attr('class', 'sg-viewport');
    var linkLayer = viewport.append('g').attr('fill', 'none');
    var nodeLayer = viewport.append('g');

    // Plain wheel pans (the tree is usually tall), Ctrl/⌘ + wheel or pinch zooms.
    var zoom = d3.zoom().scaleExtent([0.08, 3])
        .filter(function (ev) { return ev.type !== 'wheel' ? !ev.button : ev.ctrlKey || ev.metaKey; })
        .on('zoom', function (ev) { viewport.attr('transform', ev.transform); });
    svg.call(zoom).on('dblclick.zoom', null);
    svg.on('wheel.pan', function (ev) {
        if (ev.ctrlKey || ev.metaKey) return;
        ev.preventDefault();
        var k = d3.zoomTransform(svg.node()).k;
        var dx = ev.shiftKey && !ev.deltaX ? ev.deltaY : ev.deltaX;
        var dy = ev.shiftKey && !ev.deltaX ? 0 : ev.deltaY;
        svg.call(zoom.translateBy, -dx / k, -dy / k);
    }, { passive: false });
    svg.on('click', function () { clearSelection(); });

    // ── Layout + render ──
    var prev = {};        // key -> {x, y, w} from the last render, for enter/exit animation
    var current = null;   // last d3.hierarchy
    var byKey = {};
    var highlight = null; // {keys: {}, selected: key} | null

    function layout() {
        var h = d3.hierarchy(tree, function (o) { return o.collapsed ? null : visibleKids(o); });
        // Every leaf gets its own row; a parent sits on its first child's row, so the tree
        // reads top-down from the root and can never overlap. Sibling blocks get a little air.
        var cursor = 0, lastParent = null;
        (function place(d) {
            if (d.children) {
                d.children.forEach(place);
                d.x = d.children[0].x;
                return;
            }
            if (lastParent && lastParent !== d.parent) cursor += ROW * 0.4;
            d.x = cursor;
            cursor += ROW;
            lastParent = d.parent;
        })(h);
        // Columns are as wide as their widest card, so links always start at a card's right edge.
        var colW = [];
        h.each(function (d) {
            d.n = visibleKids(d.data).length;
            d.w = widthOf(d.data, d.n);
            d.h = heightOf(d.data);
            colW[d.depth] = Math.max(colW[d.depth] || 0, d.w);
        });
        var colX = [0];
        for (var i = 1; i < colW.length; i++) colX[i] = colX[i - 1] + colW[i - 1] + GAP;
        h.each(function (d) {
            d.px = colX[d.depth];
            d.py = d.x;
        });
        return h;
    }

    // Rounded elbow: out of the parent, down a shared trunk, into the child. Always the same
    // command sequence so d3 can interpolate between any two of them.
    function curve(sx, sy, tx, ty) {
        var mx = Math.max(sx, tx - GAP / 2);
        var dy = ty - sy, sign = dy < 0 ? -1 : 1;
        var r = Math.min(10, Math.abs(dy) / 2, tx - mx);
        return 'M' + sx + ',' + sy + 'H' + (mx - r) +
            'Q' + mx + ',' + sy + ' ' + mx + ',' + (sy + sign * r) +
            'V' + (ty - sign * r) +
            'Q' + mx + ',' + ty + ' ' + (mx + r) + ',' + ty + 'H' + tx;
    }

    // Links are drawn opaque (colour pre-mixed with the background) so shared trunks don't
    // stack up brighter where several semi-transparent strokes overlap.
    function linkColor(o, strength) {
        return d3.interpolateRgb(BG, colorOf(o))(strength);
    }

    // Nearest ancestor that has a position in `positions` (enter/exit animate from/to it).
    function anchorFor(d, positions) {
        for (var a = d.parent; a; a = a.parent) {
            if (positions[a.data.key]) return positions[a.data.key];
        }
        return { x: 0, y: 0, w: 0 };
    }

    // Visual attributes are set inline (not via CSS) so the PNG export looks identical.
    function drawNode(g, d) {
        var o = d.data, c = colorOf(o), H = d.h, w = d.w;
        var isRoot = o.type === 'domain', isGroup = o.type === 'group', isRisk = o.type === 'takeover';
        var f = fontOf(o), rx = isRoot ? 12 : 8;
        g.selectAll('*').remove();
        if (isRoot || isRisk) {
            g.append('rect').attr('width', w).attr('height', H).attr('rx', rx)
                .attr('fill', c).attr('opacity', isRoot ? 0.35 : 0.3).attr('filter', 'url(#sg-blur-l)');
        }
        g.append('rect').attr('width', w).attr('height', H).attr('rx', rx).attr('fill', CARD_BG);
        g.append('rect').attr('class', 'sg-node-card')
            .attr('width', w).attr('height', H).attr('rx', rx)
            .attr('fill', c).attr('fill-opacity', isRoot ? 0.16 : isGroup ? 0.13 : 0.06)
            .attr('stroke', c).attr('stroke-opacity', isRoot || isRisk ? 0.9 : isGroup ? 0.5 : 0.32)
            .attr('stroke-width', isRoot ? 1.5 : 1);
        var cx = isRoot ? 17 : 13;
        g.append('circle').attr('cx', cx).attr('cy', H / 2).attr('r', isRoot ? 7 : 5)
            .attr('fill', c).attr('opacity', 0.55).attr('filter', 'url(#sg-blur-s)');
        g.append('circle').attr('cx', cx).attr('cy', H / 2).attr('r', isRoot ? 4.5 : 3.5).attr('fill', c);

        var tx = isRoot ? 32 : 26;
        g.append('text').attr('x', tx).attr('y', H / 2).attr('dy', '0.35em')
            .attr('font-family', f.family).attr('font-size', f.size).attr('font-weight', f.weight)
            .attr('fill', isRoot ? '#ffffff' : isGroup ? c : isRisk ? '#fecdd3' : '#e2e8f0')
            .text(o.label);
        var x = tx + textWidth(o.label, f.css) + 10;

        if (isRisk) {
            var tw = textWidth('TAKEOVER', '700 9px ' + FONT) + 10;
            g.append('rect').attr('x', x).attr('y', H / 2 - 8).attr('width', tw).attr('height', 16).attr('rx', 4)
                .attr('fill', c).attr('fill-opacity', 0.2);
            g.append('text').attr('x', x + tw / 2).attr('y', H / 2).attr('dy', '0.35em').attr('text-anchor', 'middle')
                .attr('font-family', FONT).attr('font-size', 9).attr('font-weight', 700)
                .attr('fill', c).text('TAKEOVER');
        }
        if (d.n) {
            var label = badgeText(o, d.n);
            var bw = textWidth(label, '700 10px ' + FONT) + 12;
            var bx = w - bw - 7;
            g.append('rect').attr('x', bx).attr('y', H / 2 - 8).attr('width', bw).attr('height', 16).attr('rx', 8)
                .attr('fill', o.collapsed ? c : 'none').attr('fill-opacity', 0.9)
                .attr('stroke', c).attr('stroke-opacity', o.collapsed ? 0 : 0.5);
            g.append('text').attr('x', bx + bw / 2).attr('y', H / 2).attr('dy', '0.35em').attr('text-anchor', 'middle')
                .attr('font-family', FONT).attr('font-size', 10).attr('font-weight', 700)
                .attr('fill', o.collapsed ? BG : c).text(label);
        }
        var showRel = o.rel && o.type !== 'subdomain' && o.type !== 'takeover';
        g.append('title').text(o.full + (showRel ? '  (' + o.rel + ')' : ''));
    }

    function render(animate) {
        var h = layout();
        current = h;
        var nodesArr = h.descendants();
        var linksArr = h.links();
        var t = svg.transition('layout').duration(animate === false ? 0 : DURATION).ease(d3.easeCubicInOut);
        var next = {};
        byKey = {};
        nodesArr.forEach(function (d) {
            next[d.data.key] = { x: d.px, y: d.py, w: d.w };
            byKey[d.data.key] = d;
        });

        var node = nodeLayer.selectAll('g.sg-node').data(nodesArr, function (d) { return d.data.key; });
        var enter = node.enter().append('g').attr('class', 'sg-node')
            .attr('opacity', 0)
            .attr('transform', function (d) {
                var a = anchorFor(d, prev);
                return 'translate(' + (a.x + a.w) + ',' + (a.y - d.h / 2) + ')';
            })
            .on('click', onNodeClick);
        var merged = enter.merge(node);
        merged.each(function (d) { drawNode(d3.select(this), d); });
        merged.transition(t)
            .attr('opacity', 1)
            .attr('transform', function (d) { return 'translate(' + d.px + ',' + (d.py - d.h / 2) + ')'; });
        node.exit().transition(t)
            .attr('opacity', 0)
            .attr('transform', function (d) {
                var a = anchorFor(d, next);
                return 'translate(' + (a.x + a.w) + ',' + (a.y - d.h / 2) + ')';
            })
            .remove();

        var link = linkLayer.selectAll('path.sg-link-path').data(linksArr, function (l) { return l.target.data.key; });
        var linkEnter = link.enter().append('path').attr('class', 'sg-link-path')
            .attr('stroke-width', 1.4)
            .attr('d', function (l) {
                var a = prev[l.source.data.key] || anchorFor(l.target, prev);
                return curve(a.x + a.w, a.y, a.x + a.w, a.y);
            });
        linkEnter.merge(link)
            .transition(t)
            .attr('d', function (l) { return curve(l.source.px + l.source.w, l.source.py, l.target.px, l.target.py); });
        link.exit().transition(t)
            .attr('d', function (l) {
                var a = anchorFor(l.target, next);
                return curve(a.x + a.w, a.y, a.x + a.w, a.y);
            })
            .style('opacity', 0)
            .remove();

        prev = next;
        applyHighlight();
    }

    function applyHighlight() {
        var keys = highlight && highlight.keys;
        var sel = highlight && highlight.selected;
        nodeLayer.selectAll('g.sg-node').transition('hl').duration(200)
            .style('opacity', function (d) { return !keys || keys[d.data.key] ? 1 : 0.22; });
        nodeLayer.selectAll('g.sg-node').each(function (d) {
            d3.select(this).select('.sg-node-card')
                .attr('stroke', d.data.key === sel ? '#ffffff' : colorOf(d.data))
                .attr('stroke-width', d.data.key === sel ? 2.2 : d.data.type === 'domain' ? 1.5 : 1);
        });
        linkLayer.selectAll('path.sg-link-path')
            .attr('stroke', function (l) {
                if (!keys) return linkColor(l.target.data, 0.5);
                return linkColor(l.target.data, keys[l.source.data.key] && keys[l.target.data.key] ? 1 : 0.12);
            })
            .sort(function (a, b) {
                // Highlighted links on top of the dimmed ones sharing their trunk.
                var ka = keys && keys[a.target.data.key] ? 1 : 0, kb = keys && keys[b.target.data.key] ? 1 : 0;
                return ka - kb;
            });
    }

    // ── Zoom helpers ──
    function bounds(list) {
        var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
        list.forEach(function (d) {
            x0 = Math.min(x0, d.px);
            x1 = Math.max(x1, d.px + d.w);
            y0 = Math.min(y0, d.py - d.h / 2);
            y1 = Math.max(y1, d.py + d.h / 2);
        });
        return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
    }

    // opts: {max, min, top} — `min` keeps text readable, `top` aligns an overflowing tree to its top.
    function fitTo(list, opts, duration) {
        if (!list || !list.length) return;
        opts = opts || {};
        var b = bounds(list);
        var W = stage.clientWidth, H = stage.clientHeight, pad = 40;
        var k = Math.min((W - pad * 2) / Math.max(b.w, 1), (H - pad * 2) / Math.max(b.h, 1), opts.max || 1.1);
        k = Math.max(k, opts.min || 0.08);
        var tx = b.w * k <= W - pad * 2 ? (W - b.w * k) / 2 - b.x * k : pad - b.x * k;
        var ty = (H - b.h * k) / 2 - b.y * k;
        if (b.h * k > H - pad * 2 && opts.top) ty = pad - b.y * k;
        svg.transition('zoom').duration(duration == null ? 450 : duration).ease(d3.easeCubicInOut)
            .call(zoom.transform, d3.zoomIdentity.translate(tx, ty).scale(k));
    }

    function fitAll(duration) {
        fitTo(current.descendants(), { min: MIN_READABLE, top: true }, duration);
    }

    function overview() {
        fitTo(current.descendants(), { max: 1.1 });
    }

    // ── Selection / panel ──
    function ancestorsOf(o) {
        var out = [];
        for (var a = o.parent; a; a = a.parent) out.push(a);
        return out;
    }

    function selectKeys(o) {
        var keys = {};
        keys[o.key] = true;
        ancestorsOf(o).forEach(function (a) { keys[a.key] = true; });
        var d = byKey[o.key];
        if (d) d.descendants().forEach(function (x) { keys[x.data.key] = true; });
        return keys;
    }

    function select(o) {
        highlight = { keys: selectKeys(o), selected: o.key };
        applyHighlight();
        if (o.type === 'group') hidePanel();
        else showPanel(o);
    }

    function onNodeClick(ev, d) {
        ev.stopPropagation();
        var o = d.data;
        if (o.type !== 'domain' && visibleKids(o).length) o.collapsed = !o.collapsed;
        render();
        select(o);
    }

    function clearSelection() {
        highlight = null;
        applyHighlight();
        hidePanel();
    }

    function reveal(gid) {
        var o = all.find(function (x) { return x.gid === gid && active[x.type]; });
        if (!o) return;
        ancestorsOf(o).forEach(function (a) { a.collapsed = false; });
        render();
        select(o);
        var d = byKey[o.key];
        if (d) fitTo([d].concat(d.parent ? [d.parent] : [], d.children || []), { max: 1.2, min: MIN_READABLE });
    }

    function el(tag, cls, text) {
        var x = document.createElement(tag);
        if (cls) x.className = cls;
        if (text != null) x.textContent = text;
        return x;
    }

    function showPanel(o) {
        var g = TYPES[o.type];
        panelBody.textContent = '';
        var badge = el('span', 'sg-badge');
        badge.style.setProperty('--c', g.color);
        badge.appendChild(el('i', 'bi ' + g.icon));
        badge.appendChild(document.createTextNode(' ' + g.label));
        panelBody.appendChild(badge);
        panelBody.appendChild(el('div', 'sg-panel-name', o.full));

        var links = adj[o.gid] || [];
        if (links.length) {
            var title = o.type === 'ip' || o.type === 'cname' ? 'Dipakai oleh' : 'Koneksi';
            panelBody.appendChild(el('div', 'sg-panel-sub', title + ' (' + links.length + ')'));
            var list = el('ul', 'sg-panel-list');
            links.slice(0, 60).forEach(function (l) {
                var other = gNodes[l.other];
                if (!other) return;
                var li = el('li');
                var k = el('span', 'sg-kind', l.label);
                k.style.setProperty('--c', (TYPES[other.group] || TYPES.subdomain).color);
                li.appendChild(k);
                var btn = el('button', 'sg-link', fullName(other.id));
                btn.type = 'button';
                btn.addEventListener('click', function () { reveal(other.id); });
                li.appendChild(btn);
                list.appendChild(li);
            });
            panelBody.appendChild(list);
        }

        var actions = el('div', 'sg-panel-actions');
        var copy = el('button', 'sg-btn');
        copy.type = 'button';
        copy.innerHTML = '<i class="bi bi-clipboard"></i> Salin';
        copy.addEventListener('click', function () {
            if (navigator.clipboard) navigator.clipboard.writeText(o.full);
            copy.innerHTML = '<i class="bi bi-check2"></i> Tersalin';
            setTimeout(function () { copy.innerHTML = '<i class="bi bi-clipboard"></i> Salin'; }, 1200);
        });
        actions.appendChild(copy);
        if (o.type === 'subdomain' || o.type === 'takeover' || o.type === 'domain') {
            var open = el('a', 'sg-btn');
            open.href = 'https://' + o.full;
            open.target = '_blank';
            open.rel = 'noopener noreferrer';
            open.innerHTML = '<i class="bi bi-box-arrow-up-right"></i> Buka';
            actions.appendChild(open);
        }
        panelBody.appendChild(actions);
        panel.hidden = false;
    }

    function hidePanel() {
        panel.hidden = true;
    }

    document.getElementById('sg-panel-close').addEventListener('click', clearSelection);

    // ── Legend = type filter ──
    Object.keys(TYPES).forEach(function (key) {
        if (!counts[key]) return;
        var g = TYPES[key];
        var chip = el('button', 'sg-chip');
        chip.type = 'button';
        chip.style.setProperty('--c', g.color);
        chip.setAttribute('aria-pressed', 'true');
        chip.appendChild(el('span', 'sg-chip-dot'));
        chip.appendChild(el('span', null, g.label));
        chip.appendChild(el('span', 'sg-chip-count', counts[key]));
        if (key === 'domain') {
            chip.disabled = true;
        } else {
            chip.addEventListener('click', function () {
                active[key] = !active[key];
                chip.setAttribute('aria-pressed', String(active[key]));
                highlight = null;
                hidePanel();
                render();
                setTimeout(fitAll, DURATION);
            });
        }
        legend.appendChild(chip);
    });

    // ── Search ──
    var searchTimer;
    searchInput.addEventListener('input', function () {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(runSearch, 160);
    });
    searchInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape') {
            searchInput.value = '';
            runSearch();
        }
    });

    function runSearch() {
        var q = searchInput.value.trim().toLowerCase();
        if (!q) {
            searchCount.textContent = '';
            clearSelection();
            fitAll();
            return;
        }
        var hits = all.filter(function (o) {
            return o.type !== 'group' && active[o.type] && o.full.toLowerCase().indexOf(q) >= 0;
        });
        searchCount.textContent = hits.length ? hits.length + ' cocok' : 'tidak ada';
        hidePanel();
        if (!hits.length) {
            highlight = null;
            applyHighlight();
            return;
        }
        var keys = {};
        hits.forEach(function (o) {
            keys[o.key] = true;
            ancestorsOf(o).forEach(function (a) {
                a.collapsed = false;
                keys[a.key] = true;
            });
        });
        render();
        highlight = { keys: keys, selected: hits.length === 1 ? hits[0].key : null };
        applyHighlight();
        if (hits.length === 1) showPanel(hits[0]);
        fitTo(hits.map(function (o) { return byKey[o.key]; }).filter(Boolean), { max: 1.2, min: MIN_READABLE, top: true });
    }

    // ── Toolbar ──
    var actions = {
        'zoom-in': function () { svg.transition('zoom').duration(200).call(zoom.scaleBy, 1.3); },
        'zoom-out': function () { svg.transition('zoom').duration(200).call(zoom.scaleBy, 1 / 1.3); },
        fit: overview,
        expand: function (btn) {
            setExpanded(!expandedAll);
            syncExpandBtn(btn);
            render();
            setTimeout(fitAll, DURATION);
        },
        png: exportPng,
        fullscreen: function () {
            if (document.fullscreenElement) document.exitFullscreen();
            else if (card.requestFullscreen) card.requestFullscreen();
        }
    };

    function syncExpandBtn(btn) {
        btn.setAttribute('aria-pressed', String(expandedAll));
        btn.title = expandedAll ? 'Tutup semua cabang' : 'Buka semua cabang';
        btn.querySelector('i').className = 'bi ' + (expandedAll ? 'bi-arrows-collapse' : 'bi-arrows-expand');
    }

    card.querySelectorAll('.sg-toolbar [data-act]').forEach(function (btn) {
        if (btn.dataset.act === 'expand') syncExpandBtn(btn);
        btn.addEventListener('click', function () { actions[btn.dataset.act](btn); });
    });

    function exportPng() {
        var b = bounds(current.descendants());
        var pad = 40, scale = 2;
        var W = Math.ceil(b.w + pad * 2), H = Math.ceil(b.h + pad * 2);
        var clone = svg.node().cloneNode(true);
        clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
        clone.setAttribute('width', W);
        clone.setAttribute('height', H);
        clone.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
        clone.querySelector('.sg-viewport').setAttribute('transform', 'translate(' + (pad - b.x) + ',' + (pad - b.y) + ')');
        var bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        bg.setAttribute('width', '100%');
        bg.setAttribute('height', '100%');
        bg.setAttribute('fill', BG);
        clone.insertBefore(bg, clone.querySelector('.sg-viewport'));
        var img = new Image();
        img.onload = function () {
            var canvas = document.createElement('canvas');
            canvas.width = W * scale;
            canvas.height = H * scale;
            var ctx = canvas.getContext('2d');
            ctx.scale(scale, scale);
            ctx.drawImage(img, 0, 0);
            var a = document.createElement('a');
            a.download = 'subdomain-tree-' + domainName + '.png';
            a.href = canvas.toDataURL('image/png');
            a.click();
        };
        img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(clone));
    }

    document.addEventListener('fullscreenchange', function () {
        var fs = document.fullscreenElement === card;
        card.querySelector('[data-act="fullscreen"] i').className = 'bi ' + (fs ? 'bi-fullscreen-exit' : 'bi-fullscreen');
        setTimeout(fitAll, 150);
    });

    stage.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape') clearSelection();
    });

    render(false);
    fitAll(0);
})();
