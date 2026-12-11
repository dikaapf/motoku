/* "IP & DNS Saya": detect the visitor's public IP and DNS resolver from the browser. */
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

    const lookupCache = {};
    function lookup(ip) {
        if (!lookupCache[ip]) {
            lookupCache[ip] = fetchTimeout('/api/ip-lookup?ip=' + encodeURIComponent(ip), { credentials: 'same-origin' })
                .then(r => r.json())
                .catch(e => ({ error: String(e) }));
        }
        return lookupCache[ip];
    }

    function cell(text, cls) {
        const td = document.createElement('td');
        td.textContent = text == null || text === '' ? '-' : String(text);
        if (cls) td.className = cls;
        return td;
    }

    function row(...cells) {
        const tr = document.createElement('tr');
        cells.forEach(c => tr.appendChild(c));
        return tr;
    }

    function codeCell(text) {
        const td = document.createElement('td');
        const code = document.createElement('code');
        code.textContent = text;
        td.appendChild(code);
        return td;
    }

    function setVerdict(cls, text) {
        const el = $('wa-verdict');
        el.className = 'alert mb-0 mt-2 small alert-' + cls;
        el.textContent = text;
    }

    /* ── public IP ── */
    function detectIP() {
        const v4 = getJSON('https://api.ipify.org?format=json').then(d => d.ip).catch(() => '');
        const v6 = getJSON('https://api6.ipify.org?format=json')
            .then(d => (d.ip && d.ip.includes(':') ? d.ip : '')).catch(() => '');

        v4.then(ip => { $('wa-ipv4').textContent = ip || 'Tidak terdeteksi'; });
        v6.then(ip => { $('wa-ipv6').textContent = ip || 'Tidak ada konektivitas IPv6'; });

        fetchTimeout('https://1.1.1.1/cdn-cgi/trace').then(r => r.text()).then(txt => {
            const kv = Object.fromEntries(txt.trim().split('\n').map(l => l.split('=')));
            $('wa-cf').textContent = `colo ${kv.colo || '?'} · loc ${kv.loc || '?'} · WARP ${kv.warp || 'off'}`;
        }).catch(() => { $('wa-cf').textContent = 'Tidak dapat dihubungi'; });

        return Promise.all([v4, v6]).then(([ip4, ip6]) => {
            const ip = ip4 || ip6;
            const body = $('wa-geo');
            if (!ip) {
                body.replaceChildren(row(cell('IP publik tidak terdeteksi (diblokir ad-blocker/firewall?)', 'text-warning')));
                return null;
            }
            return lookup(ip).then(info => {
                if (info.error) {
                    body.replaceChildren(row(cell('Gagal mengambil geolokasi: ' + info.error, 'text-warning')));
                    return { ip };
                }
                const fields = [
                    ['Hostname', info.hostname], ['Negara', `${info.flag || ''} ${info.country} (${info.country_code})`],
                    ['Region / Kota', `${info.region} / ${info.city}`], ['Koordinat', `${info.latitude}, ${info.longitude}`],
                    ['ASN', info.asn], ['Organisasi', info.org], ['ISP', info.isp],
                    ['Timezone', info.timezone_id], ['Sumber', info.source],
                ];
                body.replaceChildren(...fields.map(([k, v]) => row(cell(k, 'fw-bold w-25'), cell(v))));
                if (info.maps_url) {
                    const td = document.createElement('td');
                    const a = document.createElement('a');
                    a.href = info.maps_url; a.target = '_blank'; a.rel = 'noopener';
                    a.className = 'btn btn-sm btn-outline-info'; a.textContent = 'Buka Peta';
                    td.appendChild(a);
                    body.appendChild(row(cell('Peta', 'fw-bold'), td));
                }
                return Object.assign({ ip }, info);
            });
        });
    }

    /* ── DNS resolver ── */
    function detectDNS() {
        const probes = [];
        for (let i = 0; i < NEXTDNS_PROBES; i++) {
            probes.push(getJSON('https://test.nextdns.io/').then(d => ({ ip: d.resolver, via: 'NextDNS' })).catch(() => null));
        }
        probes.push(getJSON('https://edns.ip-api.com/json').then(d => {
            if (d.edns && d.edns.ip) {
                $('wa-ecs').textContent = `EDNS Client Subnet dikirim resolver: ${d.edns.ip} (${d.edns.geo || '?'})`;
            }
            return d.dns ? { ip: d.dns.ip, via: 'ip-api' } : null;
        }).catch(() => null));

        return Promise.all(probes).then(results => {
            const ips = [...new Set(results.filter(r => r && r.ip).map(r => r.ip))];
            const body = $('wa-dns');
            if (!ips.length) {
                body.replaceChildren(row(Object.assign(cell('Probe DNS gagal (diblokir ad-blocker/firewall?)', 'text-warning'), { colSpan: 4 })));
                return [];
            }
            return Promise.all(ips.map(ip => lookup(ip).then(info => Object.assign({ ip }, info)))).then(list => {
                body.replaceChildren(...list.map(r => row(
                    codeCell(r.ip), cell(r.hostname),
                    cell(r.error ? r.error : `${r.asn} · ${r.org}`),
                    cell(r.error ? '' : `${r.flag || ''} ${r.country_code}`))));
                return list;
            });
        });
    }

    function verdict(client, resolvers) {
        if (!resolvers.length) { setVerdict('secondary', 'Resolver tidak terdeteksi.'); return; }
        const clientAsn = client && client.asn;
        const known = resolvers.map(r => PUBLIC_DNS[r.asn]).filter(Boolean);
        const foreign = resolvers.filter(r => r.asn && clientAsn && r.asn !== clientAsn && !PUBLIC_DNS[r.asn]);
        const countries = [...new Set(resolvers.map(r => r.country_code).filter(c => c && c !== 'N/A'))];

        if (known.length && !foreign.length) {
            setVerdict('info', `Anda memakai DNS publik: ${[...new Set(known)].join(', ')}.`);
        } else if (!foreign.length) {
            setVerdict('success', 'Resolver berada di jaringan yang sama dengan IP publik Anda (DNS bawaan ISP/VPN). ' +
                'Tidak ada indikasi kebocoran DNS.');
        } else {
            setVerdict('warning', `Resolver berada di jaringan lain (${foreign.map(r => r.asn + ' ' + r.org).join(', ')}) ` +
                `dari IP publik Anda (${clientAsn}). Jika Anda memakai VPN, ini bisa berarti DNS leak.`);
        }
        if (countries.length > 1) {
            $('wa-verdict').textContent += ` Resolver tersebar di beberapa negara: ${countries.join(', ')}.`;
        }
    }

    /* ── server side ── */
    function loadServer() {
        getJSON('/api/whereami/server').then(d => {
            $('wa-srv-ip').textContent = d.public_ip || 'Tidak terdeteksi';
            $('wa-srv-conf').textContent = (d.dns.configured || []).join(', ') || '-';
            const seen = (d.dns.seen || []).map(s => `${s.via}: ${s.ip || 'gagal'}`);
            $('wa-srv-seen').textContent = seen.join(' · ') || '-';
        }).catch(() => { $('wa-srv-ip').textContent = 'Gagal memuat'; });
    }

    function run() {
        ['wa-ipv4', 'wa-ipv6', 'wa-cf'].forEach(id => { $(id).textContent = 'Memuat...'; });
        $('wa-ecs').textContent = '';
        setVerdict('secondary', 'Menunggu hasil...');
        Promise.all([detectIP(), detectDNS()]).then(([client, resolvers]) => verdict(client, resolvers));
    }

    document.addEventListener('DOMContentLoaded', () => {
        run();
        loadServer();
        $('wa-rerun').addEventListener('click', run);
    });
})();
