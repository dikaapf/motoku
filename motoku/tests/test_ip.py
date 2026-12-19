import pytest

from tools import ip_tool


class FakeResp:
    def __init__(self, payload, status=200, text=''):
        self._payload, self.status_code, self.text = payload, status, text

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f'HTTP {self.status_code}')


IPWHOIS = {
    'success': True, 'type': 'IPv4', 'continent': 'North America', 'country': 'United States',
    'country_code': 'US', 'region': 'California', 'city': 'Mountain View', 'latitude': 37.4, 'longitude': -122.1,
    'flag': {'emoji': '🇺🇸'}, 'connection': {'asn': 15169, 'org': 'Google LLC', 'isp': 'Google LLC'},
    'timezone': {'id': 'America/Los_Angeles', 'current_time': '2026-12-11T00:00:00-08:00'},
}
IPINFO = {'ip': '8.8.8.8', 'hostname': 'dns.google', 'city': 'Mountain View', 'region': 'California',
          'country': 'US', 'loc': '37.4056,-122.0775', 'org': 'AS15169 Google LLC', 'postal': '94043',
          'timezone': 'America/Los_Angeles', 'anycast': True}


@pytest.fixture(autouse=True)
def no_ptr(monkeypatch):
    monkeypatch.setattr(ip_tool, 'reverse_dns', lambda ip: 'dns.google')


def test_track_uses_ipwhois(monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', lambda url, **kw: FakeResp(IPWHOIS))
    r = ip_tool.track('8.8.8.8')
    assert r['source'] == 'ipwho.is'
    assert r['asn'] == 'AS15169'
    assert r['hostname'] == 'dns.google'
    assert r['maps_url'].startswith('https://www.google.com/maps/@37.4,-122.1')


def test_track_falls_back_to_ipinfo_when_rate_limited(monkeypatch):
    def fake_get(url, **kw):
        if 'ipwho.is' in url:
            return FakeResp({'success': False, 'message': 'Rate limit exceeded'}, 429)
        return FakeResp(IPINFO)

    monkeypatch.setattr(ip_tool.requests, 'get', fake_get)
    r = ip_tool.track('8.8.8.8')
    assert r['source'] == 'ipinfo.io'
    assert r['asn'] == 'AS15169' and r['org'] == 'Google LLC'
    assert r['latitude'] == 37.4056 and r['anycast'] is True


def test_track_results_are_cached(monkeypatch):
    calls = []
    monkeypatch.setattr(ip_tool.requests, 'get', lambda url, **kw: calls.append(url) or FakeResp(IPWHOIS))
    ip_tool.track('8.8.8.8')
    ip_tool.track('8.8.8.8')
    assert len(calls) == 1


@pytest.mark.parametrize('bad', ['', 'not-an-ip', '999.1.1.1'])
def test_track_rejects_invalid(bad):
    with pytest.raises(ValueError):
        ip_tool.track(bad)


@pytest.mark.parametrize('private', ['10.0.0.1', '192.168.1.1', '127.0.0.1', '::1'])
def test_track_rejects_private_without_network(monkeypatch, private):
    monkeypatch.setattr(ip_tool.requests, 'get', lambda *a, **kw: pytest.fail('no network call expected'))
    with pytest.raises(ValueError, match='privat'):
        ip_tool.track(private)


def test_ip_lookup_api(client, monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', lambda url, **kw: FakeResp(IPWHOIS))
    assert client.get('/api/ip-lookup?ip=8.8.8.8').get_json()['country_code'] == 'US'
    resp = client.get('/api/ip-lookup?ip=192.168.1.1')
    assert resp.status_code == 400 and 'privat' in resp.get_json()['error']


def test_ip_page_shows_hostname_and_source(client, monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', lambda url, **kw: FakeResp(IPWHOIS))
    html = client.post('/ip', data={'ip': '8.8.8.8'}).get_data(as_text=True)
    assert 'dns.google' in html and 'ipwho.is' in html


RDAP = {
    'handle': 'NET-8-8-8-0-2', 'name': 'GOGL', 'type': 'DIRECT ALLOCATION',
    'startAddress': '8.8.8.0', 'endAddress': '8.8.8.255', 'port43': 'whois.arin.net',
    'cidr0_cidrs': [{'v4prefix': '8.8.8.0', 'length': 24}],
    'entities': [{'roles': ['registrant'], 'handle': 'GOGL',
                  'vcardArray': ['vcard', [['fn', {}, 'text', 'Google LLC']]],
                  'entities': [{'roles': ['abuse'], 'handle': 'ABUSE5250-ARIN',
                                'vcardArray': ['vcard', [['fn', {}, 'text', 'Abuse'],
                                                         ['email', {}, 'text', 'network-abuse@google.com']]]}]}],
}


def fake_get(url, **kw):
    if 'rdap.org' in url:
        return FakeResp(RDAP)
    return FakeResp(IPWHOIS)


def test_rdap_ip_parses_nested_abuse_contact(monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', fake_get)
    r = ip_tool.rdap_ip('8.8.8.8')
    assert r['cidr'] == '8.8.8.0/24'
    assert r['range'] == '8.8.8.0 - 8.8.8.255'
    assert r['owner'] == 'Google LLC'
    assert r['abuse_email'] == 'network-abuse@google.com'


def _nx(*a, **kw):
    raise ip_tool.dns.resolver.NXDOMAIN()


def test_dnsbl_statuses(monkeypatch):
    def fake_resolve(name, rtype, lifetime=None):
        if name.endswith('zen.spamhaus.org'):
            return ['127.0.0.4']
        if name.endswith('bl.spamcop.net'):
            return ['127.255.255.254']
        if name.endswith('psbl.surriel.com'):
            raise ip_tool.dns.resolver.LifetimeTimeout()
        return _nx()

    monkeypatch.setattr(ip_tool.dns.resolver, 'resolve', fake_resolve)
    by = {b['list']: b for b in ip_tool.dnsbl('192.0.2.1')}
    assert by['Spamhaus ZEN']['status'] == 'listed' and 'XBL' in by['Spamhaus ZEN']['detail']
    assert by['SpamCop']['status'] == 'error'  # refused query is not a listing
    assert by['PSBL']['status'] == 'error'
    assert by['Barracuda']['status'] == 'clean'
    assert ip_tool.dnsbl('2001:db8::1') == []


def test_check_combines_sources(monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', fake_get)
    monkeypatch.setattr(ip_tool.dns.resolver, 'resolve',
                        lambda name, rtype, lifetime=None: ['8.8.8.8'] if name == 'dns.google' and rtype == 'A' else _nx())
    r = ip_tool.check('8.8.8.8')
    assert r['hostname'] == 'dns.google' and r['fcrdns'] is True
    assert r['geo']['asn'] == 'AS15169'
    assert r['rdap']['owner'] == 'Google LLC'
    assert r['dnsbl_listed'] == [] and len(r['dnsbl']) == len(ip_tool.DNSBL_ZONES)


def test_check_survives_failing_source(monkeypatch):
    def flaky_get(url, **kw):
        if 'rdap.org' in url:
            raise RuntimeError('rdap down')
        return FakeResp(IPWHOIS)

    monkeypatch.setattr(ip_tool.requests, 'get', flaky_get)
    monkeypatch.setattr(ip_tool.dns.resolver, 'resolve', _nx)
    r = ip_tool.check('8.8.8.8')
    assert r['rdap'] == {'error': 'rdap down'}
    assert r['geo']['country_code'] == 'US'


def test_ip_check_page(client, monkeypatch):
    monkeypatch.setattr(ip_tool.requests, 'get', fake_get)
    monkeypatch.setattr(ip_tool.dns.resolver, 'resolve', _nx)
    html = client.get('/ip-check').get_data(as_text=True)
    assert 'id="ipcheck-form"' in html and 'ip_check.js' in html
    html = client.get('/ip-check?ip=8.8.8.8').get_data(as_text=True)
    assert 'GOGL' in html and 'network-abuse@google.com' in html and 'Mountain View' in html
    assert 'Tidak ada di blacklist' in html


def test_ip_check_page_rejects_private(client):
    html = client.get('/ip-check?ip=192.168.0.1').get_data(as_text=True)
    assert 'privat' in html
