"""Tests for the APK Downloader. apkeep, DNS and HTTP are faked."""

import io
import os
import re
import subprocess
import zipfile

import pytest


def _apk_bytes(marker=b''):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('AndroidManifest.xml', '<manifest package="com.demo.app"/>')
        z.writestr('classes.dex', b'dex\n035\x00' + marker)
    return buf.getvalue()


def _xapk_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('manifest.json', '{"package_name": "com.demo.app"}')
        z.writestr('com.demo.app.apk', _apk_bytes(b'BASE'))
        z.writestr('config.arm64_v8a.apk', _apk_bytes(b'S' * 4000))
    return buf.getvalue()


@pytest.fixture
def dl(tmp_path, monkeypatch):
    from tools import apk_download

    monkeypatch.setattr(apk_download, 'WORK_DIR', str(tmp_path / 'dl'))
    monkeypatch.setattr(apk_download, 'apkeep_path', lambda: '/opt/apkeep')
    monkeypatch.setattr(apk_download, '_version', lambda path: '1.1.0')
    monkeypatch.setattr(apk_download.apk_tool, '_version', lambda path: '0.10.2')
    for var in ('MOTOKU_GPLAY_EMAIL', 'MOTOKU_GPLAY_AAS_TOKEN', 'MOTOKU_GPLAY_AUTH_TOKEN'):
        monkeypatch.delenv(var, raising=False)
    return apk_download


def fake_apkeep(payload, name, calls=None):
    """subprocess.run stand-in that writes ``payload`` as ``name`` into apkeep's OUTPATH."""
    def run(cmd, **kwargs):
        if '-a' not in cmd:  # e.g. `flatscan --version` from the page footer
            return subprocess.CompletedProcess(cmd, 0, stdout='0.0.0', stderr='')
        if calls is not None:
            ini = cmd[cmd.index('-i') + 1] if '-i' in cmd else None
            calls.append({'cmd': cmd, 'ini': open(ini).read() if ini else None,
                          'ini_mode': os.stat(ini).st_mode & 0o777 if ini else None})
        path = os.path.join(cmd[-1], name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as fh:
            fh.write(payload)
        return subprocess.CompletedProcess(cmd, 0, stdout=f'{name} downloaded successfully!', stderr='')
    return run


# ── input parsing ──

def test_parse_target_variants(dl):
    assert dl.parse_target('com.whatsapp') == {'source': 'apk-pure', 'package': 'com.whatsapp',
                                               'version': None, 'url': None}
    assert dl.parse_target('com.whatsapp@2.24.1.6')['version'] == '2.24.1.6'
    play = dl.parse_target('https://play.google.com/store/apps/details?id=org.telegram.messenger&hl=id')
    assert play['package'] == 'org.telegram.messenger' and play['source'] == 'apk-pure'  # no Play creds
    pure = dl.parse_target('https://apkpure.com/telegram/org.telegram.messenger')
    assert pure['package'] == 'org.telegram.messenger'
    direct = dl.parse_target('https://example.org/files/app.apk')
    assert direct['source'] == 'url' and direct['url'].endswith('app.apk')

    for bad, msg in [('', 'Masukkan'), ('not a package', 'tidak valid'), ('com.app@bad version', 'versi'),
                     ('https://play.google.com/store/apps', 'tidak ditemukan')]:
        with pytest.raises(ValueError, match=msg):
            dl.parse_target(bad)
    with pytest.raises(ValueError, match='URL langsung'):
        dl.parse_target('https://example.org/x.apk', 'apk-pure')
    with pytest.raises(ValueError, match='versi lama'):
        dl.parse_target('com.app@1.0', 'google-play')


def test_auto_source_prefers_google_play_for_play_urls_when_configured(dl, monkeypatch):
    monkeypatch.setenv('MOTOKU_GPLAY_EMAIL', 'research@example.com')
    monkeypatch.setenv('MOTOKU_GPLAY_AAS_TOKEN', 'aas_et/secret')
    assert dl.parse_target('https://play.google.com/store/apps/details?id=com.app')['source'] == 'google-play'
    assert dl.parse_target('com.app')['source'] == 'apk-pure'


# ── downloads ──

def test_apkpure_download_extracts_base_apk_from_xapk(dl, monkeypatch):
    calls = []
    monkeypatch.setattr(dl.subprocess, 'run', fake_apkeep(_xapk_bytes(), 'com.demo.app.xapk', calls))
    download_id = dl.new_download_id()
    result = dl.download(download_id, dl.parse_target('com.demo.app'))

    cmd = calls[0]['cmd']
    assert cmd[1:5] == ['-a', 'com.demo.app', '-d', 'apk-pure'] and 'acknowledge_dangers=true' in cmd
    names = {f['name']: f for f in result['files']}
    assert names['com.demo.app.xapk']['kind'] == 'xapk'
    assert result['scan_file'] == 'com.demo.app.base.apk'
    with zipfile.ZipFile(dl.file_path(download_id, result['scan_file'])) as z:
        assert z.read('classes.dex').endswith(b'BASE')  # the base APK, not the larger split
    assert re.fullmatch(r'[0-9a-f]{64}', names['com.demo.app.base.apk']['sha256'])


def test_google_play_credentials_stay_out_of_argv(dl, monkeypatch):
    monkeypatch.setenv('MOTOKU_GPLAY_EMAIL', 'research@example.com')
    monkeypatch.setenv('MOTOKU_GPLAY_AAS_TOKEN', 'aas_et/very-secret')
    calls = []
    monkeypatch.setattr(dl.subprocess, 'run', fake_apkeep(_apk_bytes(), 'com.demo.app/base.apk', calls))
    download_id = dl.new_download_id()
    result = dl.download(download_id, dl.parse_target('com.demo.app', 'google-play'))

    call = calls[0]
    assert 'very-secret' not in ' '.join(call['cmd'])
    assert 'aas_token = aas_et/very-secret' in call['ini'] and call['ini_mode'] == 0o600
    assert not os.path.exists(os.path.join(dl.WORK_DIR, download_id, 'apkeep.ini'))
    assert result['scan_file'] == os.path.join('com.demo.app', 'base.apk')


def test_failed_download_explains_dns_block(dl, monkeypatch):
    out = ("thread 'main' panicked ... certificate verify failed ... hostname mismatch")
    monkeypatch.setattr(dl.subprocess, 'run',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 101, stdout='', stderr=out))
    with pytest.raises(RuntimeError, match='Internet Positif'):
        dl.download(dl.new_download_id(), dl.parse_target('com.demo.app'))


class FakeResponse:
    def __init__(self, body=b'', status=200, headers=None):
        self.body, self.status_code, self.headers = body, status, headers or {}
        self.is_redirect = status in (301, 302, 303, 307, 308)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)

    def iter_content(self, size):
        for i in range(0, len(self.body), size):
            yield self.body[i:i + size]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _resolver(mapping):
    def getaddrinfo(host, *_a, **_k):
        return [(2, 1, 6, '', (mapping[host], 0))]
    return getaddrinfo


def test_direct_url_download_follows_public_redirects(dl, monkeypatch):
    monkeypatch.setattr(dl.socket, 'getaddrinfo', _resolver({'example.org': '93.184.215.14',
                                                             'cdn.example.net': '93.184.215.15'}))
    responses = iter([FakeResponse(status=302, headers={'Location': 'https://cdn.example.net/build.apk'}),
                      FakeResponse(_apk_bytes(), headers={'Content-Disposition': 'attachment; filename="My App.apk"'})])
    monkeypatch.setattr(dl.requests, 'get', lambda *a, **k: next(responses))
    result = dl.download(dl.new_download_id(), dl.parse_target('https://example.org/latest'))
    assert result['scan_file'] == 'My_App.apk' and result['source'] == 'url'


@pytest.mark.parametrize('ip', ['127.0.0.1', '10.0.0.5', '169.254.169.254', '::1'])
def test_direct_url_rejects_internal_addresses(dl, monkeypatch, ip):
    monkeypatch.setattr(dl.socket, 'getaddrinfo', _resolver({'evil.example': ip}))
    monkeypatch.setattr(dl.requests, 'get', lambda *a, **k: pytest.fail('must not connect'))
    with pytest.raises(ValueError, match='internal'):
        dl.download(dl.new_download_id(), dl.parse_target('https://evil.example/x.apk'))


def test_direct_url_rejects_redirect_to_internal_and_non_zip(dl, monkeypatch):
    monkeypatch.setattr(dl.socket, 'getaddrinfo', _resolver({'example.org': '93.184.215.14',
                                                             'metadata.local': '169.254.169.254'}))
    monkeypatch.setattr(dl.requests, 'get', lambda *a, **k: FakeResponse(
        status=302, headers={'Location': 'http://metadata.local/latest'}))
    with pytest.raises(ValueError, match='internal'):
        dl.download(dl.new_download_id(), dl.parse_target('https://example.org/x.apk'))

    monkeypatch.setattr(dl.requests, 'get', lambda *a, **k: FakeResponse(b'<html>not an apk</html>'))
    with pytest.raises(ValueError, match='bukan APK'):
        dl.download(dl.new_download_id(), dl.parse_target('https://example.org/x.apk'))


def test_file_path_only_serves_listed_outputs(dl, monkeypatch):
    monkeypatch.setattr(dl.subprocess, 'run', fake_apkeep(_apk_bytes(), 'com.demo.app.apk'))
    download_id = dl.new_download_id()
    dl.download(download_id, dl.parse_target('com.demo.app'))
    assert dl.file_path(download_id, 'com.demo.app.apk')
    assert dl.file_path(download_id, '../../app.py') is None
    with pytest.raises(ValueError):
        dl.file_path('../etc', 'x.apk')


# ── routes ──

def test_downloader_route_download_then_scan(client, dl, monkeypatch, tmp_path):
    from tools import apk_tool

    monkeypatch.setattr(dl.subprocess, 'run', fake_apkeep(_apk_bytes(), 'com.demo.app.apk'))
    resp = client.post('/apk-downloader', data={'target': 'com.demo.app', 'source': 'auto'})
    assert resp.status_code == 302
    page = client.get(resp.headers['Location']).data
    assert b'com.demo.app.apk' in page and b'untuk scan' in page

    file_url = re.search(rb'href="(/apk-downloader/[0-9a-f]{32}/file/com.demo.app.apk)"', page).group(1).decode()
    got = client.get(file_url)
    assert got.status_code == 200 and 'attachment' in got.headers['Content-Disposition']
    assert got.data.startswith(b'PK')

    monkeypatch.setattr(apk_tool, 'WORK_DIR', str(tmp_path / 'apk'))
    monkeypatch.setattr(apk_tool, 'engine_status', lambda: {'available': True, 'version': 'x', 'rules': True})
    monkeypatch.setattr(apk_tool, 'scan', lambda report_id, filename: {'file_name': filename})
    download_id = file_url.split('/')[2]
    scan = client.post(f'/apk-downloader/{download_id}/scan', data={'file': 'com.demo.app.apk'})
    assert scan.status_code == 302 and '/apk?job=' in scan.headers['Location']
    assert client.post(f'/apk-downloader/{download_id}/scan', data={'file': 'nope.apk'}).status_code == 404


def test_downloader_route_validation_and_missing_engine(client, dl, monkeypatch):
    resp = client.post('/apk-downloader', data={'target': 'bukan package', 'source': 'auto'})
    assert resp.status_code == 400 and 'tidak valid' in resp.get_data(as_text=True)

    resp = client.post('/apk-downloader', data={'target': 'com.app', 'source': 'google-play'})
    assert resp.status_code == 503 and 'Google Play' in resp.get_data(as_text=True)

    monkeypatch.setattr(dl, 'apkeep_path', lambda: None)
    resp = client.post('/apk-downloader', data={'target': 'com.app', 'source': 'apk-pure'})
    assert resp.status_code == 503 and 'apkeep' in resp.get_data(as_text=True)
    assert b'APK Downloader' in client.get('/').data
