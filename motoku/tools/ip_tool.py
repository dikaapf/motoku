"""IP geolocation lookup (ipinfo-style) and "where is my IP / DNS" helpers."""

import ipaddress
import os
from concurrent.futures import ThreadPoolExecutor

import dns.resolver
import dns.reversename
import requests

from db import provider_call
from services import cache

IPWHOIS_URL = 'https://ipwho.is/{ip}'
IPINFO_URL = 'https://ipinfo.io/{ip}/json'
IPIFY_URL = 'https://api.ipify.org'
TIMEOUT = 10
CACHE_TTL = 6 * 3600

RDAP_URL = 'https://rdap.org/ip/{ip}'
RDAP_TTL = 12 * 3600

# IPv4 DNS blocklists that answer reliably without registration.
DNSBL_ZONES = (
    ('Spamhaus ZEN', 'zen.spamhaus.org'),
    ('SpamCop', 'bl.spamcop.net'),
    ('Barracuda', 'b.barracudacentral.org'),
    ('PSBL', 'psbl.surriel.com'),
    ('UCEPROTECT L1', 'dnsbl-1.uceprotect.net'),
)
SPAMHAUS_CODES = {
    '127.0.0.2': 'SBL (spam source)', '127.0.0.3': 'SBL CSS (snowshoe spam)',
    '127.0.0.4': 'XBL (exploited / botnet)', '127.0.0.9': 'SBL DROP',
    '127.0.0.10': 'PBL (dynamic / end-user range, ISP)', '127.0.0.11': 'PBL (Spamhaus-maintained)',
}


def validate(ip):
    """Return the normalized address, or raise ValueError."""
    try:
        return str(ipaddress.ip_address((ip or '').strip()))
    except ValueError:
        raise ValueError(f'"{ip}" bukan alamat IPv4/IPv6 yang valid')


def is_public(ip):
    return ipaddress.ip_address(ip).is_global


def reverse_dns(ip):
    """PTR hostname for ``ip``, or '' when there is none."""
    try:
        answer = dns.resolver.resolve(dns.reversename.from_address(ip), 'PTR', lifetime=3)
        return str(answer[0]).rstrip('.')
    except Exception:
        return ''


def _na(value):
    return value if value not in (None, '') else 'N/A'


def _maps_url(lat, lon):
    return f'https://www.google.com/maps/@{lat},{lon},8z' if lat is not None and lon is not None else ''


def _from_ipwhois(ip):
    with provider_call('ipwho.is'):
        resp = requests.get(IPWHOIS_URL.format(ip=ip), timeout=TIMEOUT)
        resp.raise_for_status()
    data = resp.json()
    if not data.get('success', True):
        raise ValueError(data.get('message', 'IP tidak valid'))
    conn = data.get('connection') or {}
    tz = data.get('timezone') or {}
    lat, lon = data.get('latitude'), data.get('longitude')
    asn = conn.get('asn')
    return {
        'type': _na(data.get('type')),
        'continent': _na(data.get('continent')),
        'country': _na(data.get('country')),
        'country_code': _na(data.get('country_code')),
        'region': _na(data.get('region')),
        'city': _na(data.get('city')),
        'latitude': _na(lat),
        'longitude': _na(lon),
        'maps_url': _maps_url(lat, lon),
        'postal': _na(data.get('postal')),
        'calling_code': _na(data.get('calling_code')),
        'capital': _na(data.get('capital')),
        'flag': (data.get('flag') or {}).get('emoji', ''),
        'asn': f'AS{asn}' if asn else 'N/A',
        'org': _na(conn.get('org')),
        'isp': _na(conn.get('isp')),
        'timezone_id': _na(tz.get('id')),
        'current_time': _na(tz.get('current_time')),
        'source': 'ipwho.is',
    }


def _from_ipinfo(ip):
    token = os.environ.get('MOTOKU_IPINFO_TOKEN')
    with provider_call('ipinfo'):
        resp = requests.get(IPINFO_URL.format(ip=ip), params={'token': token} if token else None,
                            timeout=TIMEOUT)
        resp.raise_for_status()
    data = resp.json()
    if data.get('bogon'):
        raise ValueError('Alamat privat/bogon')
    lat = lon = None
    if ',' in (data.get('loc') or ''):
        lat, lon = (float(x) for x in data['loc'].split(',', 1))
    asn, _, org = (data.get('org') or '').partition(' ')
    if not asn.startswith('AS'):
        asn, org = '', data.get('org') or ''
    return {
        'type': 'IPv6' if ':' in ip else 'IPv4',
        'continent': 'N/A',
        'country': _na(data.get('country')),
        'country_code': _na(data.get('country')),
        'region': _na(data.get('region')),
        'city': _na(data.get('city')),
        'latitude': _na(lat),
        'longitude': _na(lon),
        'maps_url': _maps_url(lat, lon),
        'postal': _na(data.get('postal')),
        'calling_code': 'N/A',
        'capital': 'N/A',
        'flag': '',
        'asn': _na(asn),
        'org': _na(org),
        'isp': _na(org),
        'timezone_id': _na(data.get('timezone')),
        'current_time': 'N/A',
        'anycast': bool(data.get('anycast')),
        'source': 'ipinfo.io',
    }


def track(ip):
    """Geolocation, network and reverse DNS for a public IP (ipwho.is, ipinfo.io as fallback)."""
    ip = validate(ip)
    if not is_public(ip):
        raise ValueError(f'{ip} adalah alamat privat/reserved — tidak punya geolokasi publik')

    key = f'iptrack:{ip}'
    cached = cache.get(key)
    if cached:
        return cached

    errors = []
    info = None
    for provider in (_from_ipwhois, _from_ipinfo):
        try:
            info = provider(ip)
            break
        except Exception as e:  # rate limit, outage: try the next provider
            errors.append(f'{provider.__name__[6:]}: {e}')
    if info is None:
        raise RuntimeError('Semua penyedia geolokasi gagal (' + '; '.join(errors) + ')')

    result = {'ip': ip, 'hostname': reverse_dns(ip) or 'N/A', **info}
    cache.set(key, result, ttl=CACHE_TTL)
    return result


def my_ip():
    """Public IP of the Motoku server itself (as seen by ipify)."""
    with provider_call('ipify.org'):
        resp = requests.get(IPIFY_URL, timeout=5)
        resp.raise_for_status()
    return resp.text.strip()


def _rdap_entities(entities, found=None):
    """Flatten nested RDAP entities into {role: (name, email)}, first one per role."""
    found = {} if found is None else found
    for ent in entities or []:
        name = email = ''
        vcard = (ent.get('vcardArray') or [None, []])[1]
        for item in vcard:
            if item[0] == 'fn':
                name = item[3]
            elif item[0] == 'email' and not email:
                email = item[3]
        for role in ent.get('roles') or []:
            found.setdefault(role, (name or ent.get('handle', ''), email))
        _rdap_entities(ent.get('entities'), found)
    return found


def rdap_ip(ip):
    """Network block, owner and abuse contact from the regional registry (RDAP)."""
    key = f'iprdap:{ip}'
    cached = cache.get(key)
    if cached:
        return cached
    with provider_call('rdap'):
        resp = requests.get(RDAP_URL.format(ip=ip), headers={'Accept': 'application/rdap+json'},
                            timeout=TIMEOUT)
        resp.raise_for_status()
    data = resp.json()
    roles = _rdap_entities(data.get('entities'))
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get('cidr0_cidrs') or []]
    owner = roles.get('registrant') or roles.get('administrative') or ('', '')
    abuse = roles.get('abuse') or ('', '')
    result = {
        'handle': _na(data.get('handle')),
        'name': _na(data.get('name')),
        'type': _na(data.get('type')),
        'range': f"{data.get('startAddress')} - {data.get('endAddress')}" if data.get('startAddress') else 'N/A',
        'cidr': ', '.join(cidrs) or 'N/A',
        'country': _na(data.get('country')),
        'owner': _na(owner[0]),
        'abuse_email': abuse[1] or owner[1] or 'N/A',
        'registry': _na(data.get('port43')),
    }
    cache.set(key, result, ttl=RDAP_TTL)
    return result


def _dnsbl_one(ip, label, zone):
    query = '.'.join(reversed(ip.split('.'))) + '.' + zone
    try:
        codes = sorted(str(r) for r in dns.resolver.resolve(query, 'A', lifetime=4))
    except dns.resolver.NXDOMAIN:
        return {'list': label, 'zone': zone, 'status': 'clean', 'codes': []}
    except Exception as e:
        return {'list': label, 'zone': zone, 'status': 'error', 'codes': [], 'detail': e.__class__.__name__}
    # 127.255.255.x: the list refused the query (e.g. sent through a public resolver).
    if any(c.startswith('127.255.255.') for c in codes):
        return {'list': label, 'zone': zone, 'status': 'error', 'codes': codes,
                'detail': 'Query ditolak (resolver publik/terbuka)'}
    detail = ', '.join(SPAMHAUS_CODES.get(c, c) for c in codes) if zone == 'zen.spamhaus.org' else ''
    return {'list': label, 'zone': zone, 'status': 'listed', 'codes': codes, 'detail': detail}


def dnsbl(ip):
    """Look the IPv4 address up in common DNS blocklists (IPv6 is not supported by most)."""
    if ':' in ip:
        return []
    with ThreadPoolExecutor(max_workers=len(DNSBL_ZONES)) as pool:
        return list(pool.map(lambda z: _dnsbl_one(ip, *z), DNSBL_ZONES))


def forward_confirmed(ip, hostname):
    """True when ``hostname`` resolves back to ``ip`` (FCrDNS), None without a hostname."""
    if not hostname or hostname == 'N/A':
        return None
    addrs = set()
    for rtype in ('A', 'AAAA'):
        try:
            addrs.update(str(r) for r in dns.resolver.resolve(hostname, rtype, lifetime=3))
        except Exception:
            pass
    return ip in addrs


def check(ip):
    """Full report for one public IP: geolocation, RDAP network, reverse DNS and blocklists."""
    ip = validate(ip)
    if not is_public(ip):
        raise ValueError(f'{ip} adalah alamat privat/reserved — tidak punya geolokasi publik')

    def safe(fn):
        try:
            return fn(ip)
        except Exception as e:
            return {'error': str(e) or e.__class__.__name__}

    with ThreadPoolExecutor(max_workers=3) as pool:
        geo_f, rdap_f, bl_f = (pool.submit(safe, fn) for fn in (track, rdap_ip, dnsbl))
        geo, rdap, blocklists = geo_f.result(), rdap_f.result(), bl_f.result()
    if isinstance(blocklists, dict):  # dnsbl() itself failed
        blocklists = []

    hostname = geo.get('hostname') if 'error' not in geo else reverse_dns(ip) or 'N/A'
    listed = [b['list'] for b in blocklists if b['status'] == 'listed']
    return {
        'ip': ip,
        'version': 6 if ':' in ip else 4,
        'hostname': hostname,
        'fcrdns': forward_confirmed(ip, hostname),
        'geo': geo,
        'rdap': rdap,
        'dnsbl': blocklists,
        'dnsbl_listed': listed,
    }
