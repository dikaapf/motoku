"""IP geolocation lookup (ipinfo-style) and "where is my IP / DNS" helpers."""

import ipaddress
import os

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

# Names that answer with the address of the recursive resolver that asked them.
DNS_WHOAMI = (
    ('Akamai', 'whoami.akamai.net', 'A'),
    ('Google', 'o-o.myaddr.l.google.com', 'TXT'),
)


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


def server_dns():
    """Resolvers configured on the server, and the egress resolver IPs the internet sees."""
    try:
        configured = list(dns.resolver.get_default_resolver().nameservers)
    except Exception:
        configured = []
    seen = []
    for label, name, rtype in DNS_WHOAMI:
        try:
            answer = dns.resolver.resolve(name, rtype, lifetime=5)
            for r in answer:
                value = str(r).strip('"')
                if rtype == 'TXT' and value.startswith('edns0-client-subnet'):
                    continue
                seen.append({'via': label, 'ip': value})
        except Exception as e:
            seen.append({'via': label, 'ip': '', 'error': str(e) or e.__class__.__name__})
    return {'configured': configured, 'seen': seen}


def client_ips(req):
    """Addresses the HTTP request reached Motoku from (direct peer and proxy headers)."""
    forwarded = [p.strip() for p in req.headers.get('X-Forwarded-For', '').split(',') if p.strip()]
    return {
        'remote_addr': req.remote_addr or '',
        'x_forwarded_for': forwarded,
        'x_real_ip': req.headers.get('X-Real-IP', ''),
    }
