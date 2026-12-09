/* APK Decompiler viewer: lazy file tree, highlighted source view, full-text search.
 * Decompiled code comes from untrusted samples — it is only ever inserted as
 * text (textContent) or as highlight.js output, which escapes its input. */
(function () {
    'use strict';
    const root = document.getElementById('decompiler');
    if (!root) return;

    const base = root.dataset.base;
    const treeEl = document.getElementById('dc-tree');
    const resultsEl = document.getElementById('dc-results');
    const viewEl = document.getElementById('dc-view');
    const pathEl = document.getElementById('dc-path');
    const metaEl = document.getElementById('dc-meta');
    const copyBtn = document.getElementById('dc-copy');
    const rawBtn = document.getElementById('dc-raw');
    const HIGHLIGHT_MAX = 400 * 1024;
    let current = null;      // {path, content}
    let activeRow = null;

    const el = (tag, cls, text) => {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;
        return node;
    };
    const fmtSize = (n) => n == null ? '' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} kB` : `${(n / 1048576).toFixed(1)} MB`;
    const api = async (what, params) => {
        const resp = await fetch(`${base}/${what}?${new URLSearchParams(params)}`, {headers: {Accept: 'application/json'}});
        const body = await resp.json().catch(() => ({error: `HTTP ${resp.status}`}));
        if (!resp.ok) throw new Error(body.error || `HTTP ${resp.status}`);
        return body;
    };
    const fileIcon = (name) => {
        const ext = name.slice(name.lastIndexOf('.') + 1).toLowerCase();
        return {java: 'bi-filetype-java text-warning', kt: 'bi-filetype-java text-info', xml: 'bi-filetype-xml text-success',
                json: 'bi-filetype-json text-info', png: 'bi-file-image text-secondary', webp: 'bi-file-image text-secondary',
                jpg: 'bi-file-image text-secondary', so: 'bi-cpu text-danger', dex: 'bi-file-binary text-danger',
                html: 'bi-filetype-html text-warning', js: 'bi-filetype-js text-warning'}[ext] || 'bi-file-earmark text-secondary';
    };

    // ── tree ──
    async function loadDir(container, path, depth) {
        container.replaceChildren(el('div', 'dc-loading', 'Memuat…'));
        let data;
        try {
            data = await api('tree', {path});
        } catch (err) {
            container.replaceChildren(el('div', 'dc-error', err.message));
            return;
        }
        container.replaceChildren();
        for (const entry of data.entries) container.appendChild(node(entry, depth));
        if (data.truncated) container.appendChild(el('div', 'dc-loading', 'Daftar dipotong — gunakan pencarian'));
        if (!data.entries.length) container.appendChild(el('div', 'dc-loading', '(kosong)'));
    }

    function node(entry, depth) {
        const wrap = el('div', 'dc-node');
        const row = el('button', 'dc-row');
        row.type = 'button';
        row.style.paddingLeft = `${8 + depth * 14}px`;
        row.dataset.path = entry.path;
        row.title = entry.path;
        const caret = el('i', entry.dir ? 'bi bi-chevron-right dc-caret' : 'dc-caret');
        const icon = el('i', entry.dir ? 'bi bi-folder-fill text-warning' : `bi ${fileIcon(entry.name)}`);
        row.append(caret, icon, el('span', 'dc-name', entry.name));
        if (!entry.dir) row.appendChild(el('span', 'dc-size', fmtSize(entry.size)));
        wrap.appendChild(row);
        if (entry.dir) {
            const kids = el('div', 'dc-kids d-none');
            kids.setAttribute('role', 'group');
            wrap.appendChild(kids);
            row.addEventListener('click', () => toggle(row, kids, entry.path, depth));
        } else {
            row.addEventListener('click', () => openFile(entry.path));
        }
        return wrap;
    }

    function toggle(row, kids, path, depth, forceOpen) {
        const open = forceOpen || kids.classList.contains('d-none');
        kids.classList.toggle('d-none', !open);
        row.querySelector('.dc-caret').className = `bi ${open ? 'bi-chevron-down' : 'bi-chevron-right'} dc-caret`;
        row.querySelector('.bi-folder-fill, .bi-folder2-open').className = `bi ${open ? 'bi-folder2-open' : 'bi-folder-fill'} text-warning`;
        if (open && !kids.dataset.loaded) {
            kids.dataset.loaded = '1';
            return loadDir(kids, path, depth + 1);
        }
        return Promise.resolve();
    }

    /** Expand the tree down to ``path`` (a file or folder) and select it. */
    async function reveal(path) {
        const parts = path.split('/');
        let prefix = '';
        for (let i = 0; i < parts.length; i++) {
            prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
            const row = treeEl.querySelector(`.dc-row[data-path="${CSS.escape(prefix)}"]`);
            if (!row) return;
            const kids = row.nextElementSibling;
            if (kids && kids.classList.contains('dc-kids')) {
                await toggle(row, kids, prefix, i, true);
            } else {
                select(row);
            }
            if (i === parts.length - 1) row.scrollIntoView({block: 'nearest'});
        }
    }

    function select(row) {
        if (activeRow) activeRow.classList.remove('active');
        activeRow = row;
        if (row) row.classList.add('active');
    }

    // ── viewer ──
    async function openFile(path, line) {
        showResults(false);
        pathEl.textContent = path;
        metaEl.textContent = 'memuat…';
        select(treeEl.querySelector(`.dc-row[data-path="${CSS.escape(path)}"]`));
        let data;
        try {
            data = await api('file', {path});
        } catch (err) {
            metaEl.textContent = '';
            viewEl.replaceChildren(el('div', 'dc-error', err.message));
            return;
        }
        current = data;
        rawBtn.href = `${base}/raw?${new URLSearchParams({path})}`;
        rawBtn.classList.remove('d-none');
        copyBtn.classList.toggle('d-none', data.binary);
        metaEl.textContent = [fmtSize(data.size), data.binary ? 'biner' : data.language, data.truncated ? 'dipotong 2 MB' : '']
            .filter(Boolean).join(' · ');
        if (data.binary) {
            const empty = el('div', 'dc-empty');
            empty.append(el('i', 'bi bi-file-binary'), el('div', '', 'File biner — gunakan tombol unduh.'));
            viewEl.replaceChildren(empty);
            return;
        }
        const lines = data.content.split('\n');
        if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
        const gutter = el('pre', 'dc-gutter', lines.map((_, i) => i + 1).join('\n'));
        const code = el('code', `hljs language-${data.language}`);
        const text = lines.join('\n');
        if (window.hljs && data.language !== 'plaintext' && text.length <= HIGHLIGHT_MAX && hljs.getLanguage(data.language)) {
            code.innerHTML = hljs.highlight(text, {language: data.language, ignoreIllegals: true}).value;
        } else {
            code.textContent = text;
        }
        const pre = el('pre', 'dc-code');
        pre.appendChild(code);
        const marker = el('div', 'dc-mark d-none');
        const scroller = el('div', 'dc-scroll');
        scroller.append(gutter, pre, marker);
        viewEl.replaceChildren(scroller);
        if (line) goToLine(scroller, gutter, marker, line);
        else viewEl.scrollTop = 0;
    }

    function goToLine(scroller, gutter, marker, line) {
        const style = getComputedStyle(gutter);
        const lh = parseFloat(style.lineHeight) || 18;
        const top = gutter.offsetTop + (parseFloat(style.paddingTop) || 0) + (line - 1) * lh;
        marker.style.top = `${top}px`;
        marker.style.height = `${lh}px`;
        marker.classList.remove('d-none');
        viewEl.scrollTop = Math.max(0, top - viewEl.clientHeight / 3);
    }

    copyBtn.addEventListener('click', async () => {
        if (!current || current.binary) return;
        try {
            await navigator.clipboard.writeText(current.content);
            copyBtn.innerHTML = '<i class="bi bi-check2"></i>';
        } catch (_e) {
            copyBtn.innerHTML = '<i class="bi bi-x"></i>';
        }
        setTimeout(() => { copyBtn.innerHTML = '<i class="bi bi-clipboard"></i>'; }, 1200);
    });

    // ── search ──
    function showResults(on) {
        resultsEl.classList.toggle('d-none', !on);
        treeEl.classList.toggle('d-none', on);
    }

    document.getElementById('dc-search-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const q = document.getElementById('dc-q').value.trim();
        if (q.length < 3) return;
        showResults(true);
        resultsEl.replaceChildren(el('div', 'dc-loading', `Mencari “${q}”…`));
        let data;
        try {
            data = await api('search', {q, scope: document.getElementById('dc-scope').value});
        } catch (err) {
            resultsEl.replaceChildren(el('div', 'dc-error', err.message));
            return;
        }
        const head = el('div', 'dc-results-head');
        head.appendChild(el('span', '', `${data.hits.length}${data.partial ? '+' : ''} hasil di ${data.files} file`));
        const back = el('button', 'btn btn-sm btn-link p-0', '← kembali ke tree');
        back.type = 'button';
        back.addEventListener('click', () => showResults(false));
        head.appendChild(back);
        resultsEl.replaceChildren(head);
        let lastPath = null;
        for (const hit of data.hits) {
            if (hit.path !== lastPath) {
                resultsEl.appendChild(el('div', 'dc-hit-file', hit.path));
                lastPath = hit.path;
            }
            const row = el('button', 'dc-hit');
            row.type = 'button';
            row.append(el('span', 'dc-hit-line', String(hit.line)), el('span', 'dc-hit-text', hit.text));
            row.addEventListener('click', async () => {
                await openFile(hit.path, hit.line);
                showResults(true);
            });
            resultsEl.appendChild(row);
        }
        if (!data.hits.length) resultsEl.appendChild(el('div', 'dc-loading', 'Tidak ada hasil.'));
    });

    root.querySelectorAll('.dc-pkg').forEach((btn) => btn.addEventListener('click', () => {
        showResults(false);
        reveal(btn.dataset.path);
    }));

    // ── start ──
    loadDir(treeEl, '', 0).then(async () => {
        const first = root.dataset.open;
        if (first) {
            await reveal(first.split('/')[0]);
            openFile(first);
        }
    });
})();
