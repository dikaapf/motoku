"""Tests for the APK Scanner. The FlatScan binary is faked via subprocess.run."""

import io
import json
import os
import re
import subprocess
import zipfile

import pytest

FLATSCAN_OUTPUT = {
    'tool': 'FlatScan', 'version': '0.10.2', 'target': '/srv/data/apk/x/demo.apk', 'file_name': 'demo.apk',
    'file_type': 'APK package', 'size': 2048, 'duration': '5ms', 'risk_score': 90, 'verdict': 'Likely malicious',
    'hashes': {'md5': 'a' * 32, 'sha1': 'b' * 40, 'sha256': 'c' * 64, 'sha512': 'd' * 128},
    'findings': [
        {'severity': 'Medium', 'category': 'Network', 'title': 'Hardcoded URL', 'score': 6},
        {'severity': 'High', 'category': 'Android', 'title': 'Accessibility service capability', 'score': 18,
         'technique': 'Input Capture (T1417)', 'evidence': 'BIND_ACCESSIBILITY_SERVICE'},
    ],
    'iocs': {'urls': ['http://evil-c2.example.top/gate.php'], 'domains': ['evil-c2.example.top'],
             'ipv4': ['203.0.113.7']},
    'apk': {'package_name': 'com.demo.flashlight', 'version_name': '1.2', 'version_code': '3', 'file_count': 4,
            'permissions': [{'name': 'android.permission.INTERNET', 'risk': 'Info'},
                            {'name': 'android.permission.BIND_ACCESSIBILITY_SERVICE', 'risk': 'High'}],
            'exported_components': [{'type': 'receiver', 'name': 'com.demo.flashlight.SmsRx', 'exported': True}]},
    'profile': {'classification': 'Likely malicious', 'malware_type': ['Android banker/riskware'],
                'recommended_actions': ['Block the recovered C2 indicators.']},
}


def _apk_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('AndroidManifest.xml', '<manifest package="com.demo.flashlight"/>')
        z.writestr('classes.dex', b'dex\n035\x00')
    return buf.getvalue()


@pytest.fixture
def fake_engine(tmp_path, monkeypatch):
    """Point the tool at a temp work dir and a fake FlatScan that writes both reports."""
    from tools import apk_tool

    monkeypatch.setattr(apk_tool, 'WORK_DIR', str(tmp_path / 'apk'))
    monkeypatch.setattr(apk_tool, 'binary_path', lambda: '/opt/flatscan')
    monkeypatch.setattr(apk_tool, '_version', lambda path: '0.10.2')
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        for flag in ('--html', '--pdf'):
            with open(cmd[cmd.index(flag) + 1], 'w') as fh:
                fh.write('<html><script>x</script></html>')
        return subprocess.CompletedProcess(cmd, 20, stdout=json.dumps(FLATSCAN_OUTPUT), stderr='')

    monkeypatch.setattr(apk_tool.subprocess, 'run', fake_run)
    return calls


class Upload:
    def __init__(self, data, filename):
        self.stream = io.BytesIO(data)
        self.filename = filename

    def save(self, path):
        with open(path, 'wb') as fh:
            fh.write(self.stream.read())


def test_save_upload_validates_extension_and_magic(fake_engine):
    from tools import apk_tool

    with pytest.raises(ValueError, match='.apk'):
        apk_tool.save_upload(Upload(_apk_bytes(), 'notes.txt'))
    with pytest.raises(ValueError, match='bukan APK'):
        apk_tool.save_upload(Upload(b'MZ\x90\x00 not a zip', 'evil.apk'))

    report_id, filename = apk_tool.save_upload(Upload(_apk_bytes(), '../../My App.apk'))
    assert re.fullmatch(r'[0-9a-f]{32}', report_id)
    assert filename == 'My_App.apk'
    assert os.path.isfile(os.path.join(apk_tool.WORK_DIR, report_id, filename))


def test_scan_normalises_output_and_deletes_sample(fake_engine):
    from tools import apk_tool

    report_id, filename = apk_tool.save_upload(Upload(_apk_bytes(), 'demo.apk'))
    result = apk_tool.scan(report_id, filename)

    cmd = fake_engine[0]
    assert cmd[:3] == ['/opt/flatscan', '-m', 'deep'] and '--json' in cmd and '--quiet' in cmd
    assert not os.path.exists(os.path.join(apk_tool.WORK_DIR, report_id, filename))
    assert result['target'] == 'demo.apk'  # server path hidden
    assert result['level'] == 'malicious'
    assert result['reports'] == {'html': True, 'pdf': True}
    assert [f['severity'] for f in result['findings']] == ['High', 'Medium']
    assert result['severity_counts']['High'] == 1
    assert result['apk']['permissions'][0]['risk'] == 'High'


def test_scan_failure_still_deletes_sample(fake_engine, monkeypatch):
    from tools import apk_tool

    report_id, filename = apk_tool.save_upload(Upload(_apk_bytes(), 'demo.apk'))
    monkeypatch.setattr(apk_tool.subprocess, 'run',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, stdout='', stderr='bad flag'))
    with pytest.raises(RuntimeError, match='exit 2'):
        apk_tool.scan(report_id, filename)
    assert not os.path.exists(os.path.join(apk_tool.WORK_DIR, report_id, filename))


def test_report_id_is_validated():
    from tools import apk_tool

    with pytest.raises(ValueError):
        apk_tool.report_file('../../etc', 'html')
    assert apk_tool.report_file('a' * 32, 'exe') is None


def test_apk_route_upload_scan_and_render(client, fake_engine):
    resp = client.post('/apk', data={'apk': (io.BytesIO(_apk_bytes()), 'demo.apk')},
                       content_type='multipart/form-data')
    assert resp.status_code == 302
    page = client.get(resp.headers['Location']).data
    assert b'com.demo.flashlight' in page
    assert b'Likely malicious' in page
    assert b'BIND_ACCESSIBILITY_SERVICE' in page
    assert b'evil-c2.example.top' in page
    assert b'data-tool="apk"' in page

    report_url = re.search(rb'href="(/apk/report/[0-9a-f]{32}\.html)"', page).group(1).decode()
    report = client.get(report_url)
    assert report.status_code == 200
    assert report.headers['Content-Security-Policy'].startswith('sandbox')
    pdf = client.get(report_url.replace('.html', '.pdf'))
    assert pdf.status_code == 200 and 'attachment' in pdf.headers['Content-Disposition']
    assert client.get('/apk/report/' + 'f' * 32 + '.html').status_code == 404


def test_apk_route_rejects_bad_file_and_missing_engine(client, fake_engine, monkeypatch):
    from tools import apk_tool

    resp = client.post('/apk', data={'apk': (io.BytesIO(b'hello'), 'x.apk')}, content_type='multipart/form-data')
    assert resp.status_code == 400 and b'bukan APK' in resp.data

    monkeypatch.setattr(apk_tool, 'binary_path', lambda: None)
    resp = client.post('/apk', data={'apk': (io.BytesIO(_apk_bytes()), 'demo.apk')},
                       content_type='multipart/form-data')
    assert resp.status_code == 503
    assert b'build_flatscan.sh' in client.get('/apk').data


def test_apk_upload_limit_is_separate_from_global(client, fake_engine, monkeypatch):
    monkeypatch.setenv('MOTOKU_APK_MAX_MB', '1')
    big = b'PK\x03\x04' + b'\x00' * (2 * 1024 * 1024)
    resp = client.post('/apk', data={'apk': (io.BytesIO(big), 'big.apk')}, content_type='multipart/form-data')
    assert resp.status_code == 413
    assert b'maks 1 MB' in resp.data


def test_apk_result_imports_into_case(client, fake_engine):
    from services import importer
    from tools import apk_tool

    bundle = importer.extract('apk', apk_tool.summarise(dict(FLATSCAN_OUTPUT), 'a' * 32, 'demo.apk'))
    values = {(e['type'], e['value']) for e in bundle['entities']}
    assert ('hash', 'c' * 64) in values
    assert ('url', 'http://evil-c2.example.top/gate.php') in values
    assert ('ip', '203.0.113.7') in values
    assert ('other', 'com.demo.flashlight') in values
    assert any(f['severity'] == 'critical' and 'skor 90' in f['title'] for f in bundle['findings'])
    assert any(f['title'] == 'Accessibility service capability' for f in bundle['findings'])


def test_apk_listed_in_catalog(client):
    assert b'/apk' in client.get('/').data
