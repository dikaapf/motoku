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


def test_whereami_page_shows_request_addresses(client):
    html = client.get('/my-ip', headers={'X-Forwarded-For': '203.0.113.7, 10.0.0.2'}).get_data(as_text=True)
    assert 'whereami.js' in html
    assert '203.0.113.7, 10.0.0.2' in html


def test_whereami_server_api(client, monkeypatch):
    monkeypatch.setattr(ip_tool, 'my_ip', lambda: '198.51.100.9')
    monkeypatch.setattr(ip_tool, 'server_dns', lambda: {'configured': ['127.0.0.11'],
                                                         'seen': [{'via': 'Akamai', 'ip': '36.37.67.226'}]})
    data = client.get('/api/whereami/server').get_json()
    assert data['public_ip'] == '198.51.100.9'
    assert data['dns']['seen'][0]['ip'] == '36.37.67.226'


def test_server_dns_parses_whoami(monkeypatch):
    class Ans(list):
        pass

    def fake_resolve(name, rtype, lifetime=None):
        if name == 'whoami.akamai.net':
            return Ans(['36.37.67.226'])
        return Ans(['"36.37.78.202"', '"edns0-client-subnet 182.23.55.0/24"'])

    monkeypatch.setattr(ip_tool.dns.resolver, 'resolve', fake_resolve)
    seen = ip_tool.server_dns()['seen']
    assert seen == [{'via': 'Akamai', 'ip': '36.37.67.226'}, {'via': 'Google', 'ip': '36.37.78.202'}]
