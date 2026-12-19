/* IP Checker: "Gunakan IP saya" and the in-browser DNS resolver (leak) test. */
(function () {
    'use strict';

    const NEXTDNS_PROBES = 3;
    const TIMEOUT_MS = 8000;
    // ASNs of well-known public resolvers: a resolver here is a deliberate choice, not an ISP default.
    const PUBLIC_DNS = {
        AS15169: 'Google Public DNS', AS13335: 'Cloudflare 1.1.1.1', AS19281: 'Quad9',
        AS36692: 'Cisco OpenDNS', AS42: 'Quad9 / PCH', AS20473: 'NextDNS / Vultr',
        AS205157: 'AdGuard DNS', AS212772: 'AdGuard DNS', AS397232: 'CleanBrowsing',
    };

    const $ = id => document.getElementById(id);

    function fetchTimeout(url, opts) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
        return fetch(url, Object.assign({ signal: ctrl.signal, cache: 'no-store' }, opts || {}))
            .finally(() => clearTimeout(timer));
    }

    const getJSON = url => fetchTimeout(url).then(r => r.json());
    const myIP = () => getJSON('https://api.ipify.org?format=json').then(d => d.ip);

    const lookupCache = {};
    function lookup(ip) {
        if (!lookupCache[ip]) {
            lookupCache[ip] = fetchTimeout('/api/ip-lookup?ip=' + encodeURIComponent(ip), { credentials: 'same-origin' })
                .then(r => r.json())
                .catch(e => ({ error: String(e) }));
        }
        return lookupCache[ip];
    }

    function cell(text) {
        const td = document.createElement('td');
        td.textContent = text == null || text === '' ? '-' : String(text);
        return td;
    }

    function row(...cells) {
        const tr = document.createElement('tr');
        cells.forEach(c => tr.appendChild(c));
        return tr;
    }

    function setVerdict(cls, text) {
        const el = $('dnstest-verdict');
        el.className = 'alert mb-0 mt-2 small alert-' + cls;
        el.textContent = text;
    }

    /* ── "Gunakan IP saya" ── */
    function useMyIP() {
        const btn = $('ipcheck-mine');
        btn.disabled = true;
        myIP().then(ip => {
            $('ip').value = ip;
            $('ipcheck-form').submit();
        }).catch(() => {
            btn.disabled = false;
            $('ipcheck-mine-note').textContent = 'Gagal mendeteksi IP (diblokir ad-blocker/firewall?).';
            $('ipcheck-mine-note').className = 'text-warning d-block mt-2 small';
        });
    }

    /* ── DNS resolver test ── */
    function probeResolvers() {
        const probes = [];
        for (let i = 0; i < NEXTDNS_PROBES; i++) {
            probes.push(getJSON('https://test.nextdns.io/').then(d => d.resolver).catch(() => null));
        }
        probes.push(getJSON('https://edns.ip-api.com/json').then(d => {
            if (d.edns && d.edns.ip) {
                $('dnstest-ecs').textContent = `EDNS Client Subnet dikirim resolver: ${d.edns.ip} (${d.edns.geo || '?'})`;
            }
            return d.dns ? d.dns.ip : null;
        }).catch(() => null));
        return Promise.all(probes).then(ips => [...new Set(ips.filter(Boolean))]);
    }

    function verdict(client, resolvers) {
        if (!resolvers.length) { setVerdict('secondary', 'Resolver tidak terdeteksi.'); return; }
        const clientAsn = client && client.asn;
        const known = [...new Set(resolvers.map(r => PUBLIC_DNS[r.asn]).filter(Boolean))];
        const foreign = resolvers.filter(r => r.asn && clientAsn && r.asn !== clientAsn && !PUBLIC_DNS[r.asn]);
        if (known.length && !foreign.length) {
            setVerdict('info', `Anda memakai DNS publik: ${known.join(', ')}.`);
        } else if (!foreign.length) {
            setVerdict('success', 'Resolver berada di jaringan yang sama dengan IP publik Anda (DNS bawaan ISP/VPN). ' +
                'Tidak ada indikasi kebocoran DNS.');
        } else {
            setVerdict('warning', `Resolver berada di jaringan lain (${foreign.map(r => r.asn + ' ' + r.org).join(', ')}) ` +
                `dari IP publik Anda (${clientAsn || '?'}). Jika Anda memakai VPN, ini bisa berarti DNS leak.`);
        }
    }

    function runDnsTest() {
        const btn = $('dnstest-run');
        const rows = $('dnstest-rows');
        btn.disabled = true;
        $('dnstest-body').classList.remove('d-none');
        $('dnstest-ecs').textContent = '';
        rows.replaceChildren(row(Object.assign(cell('Menjalankan probe...'), { colSpan: 4 })));
        setVerdict('secondary', 'Menunggu hasil...');

        const client = myIP().then(lookup).catch(() => null);
        probeResolvers().then(ips => {
            if (!ips.length) {
                rows.replaceChildren(row(Object.assign(cell('Probe DNS gagal (diblokir ad-blocker/firewall?)'), { colSpan: 4 })));
                return [];
            }
            return Promise.all(ips.map(ip => lookup(ip).then(info => Object.assign({ ip }, info)))).then(list => {
                rows.replaceChildren(...list.map(r => {
                    const ipCell = document.createElement('td');
                    const code = document.createElement('code');
                    code.textContent = r.ip;
                    ipCell.appendChild(code);
                    return row(ipCell, cell(r.hostname), cell(r.error ? r.error : `${r.asn} · ${r.org}`),
                        cell(r.error ? '' : `${r.flag || ''} ${r.country_code}`));
                }));
                return list;
            });
        }).then(list => client.then(c => verdict(c, list)))
            .finally(() => { btn.disabled = false; });
    }

    document.addEventListener('DOMContentLoaded', () => {
        $('ipcheck-mine').addEventListener('click', useMyIP);
        $('dnstest-run').addEventListener('click', runDnsTest);
    });
})();
