"""Tests for the APK Converter. Java tools are faked except in the optional real-toolchain test."""

import io
import json
import os
import re
import subprocess
import zipfile

import pytest


def _apk_bytes(marker=b''):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('AndroidManifest.xml', b'\x03\x00\x08\x00' + marker)
        z.writestr('classes.dex', b'dex\n035\x00' + marker)
    return buf.getvalue()


def _bundle(path, members):
    with zipfile.ZipFile(path, 'w') as z:
        for name, data in members.items():
            z.writestr(name, data)
    return str(path)


def _xapk(path):
    return _bundle(path, {
        'manifest.json': json.dumps({'package_name': 'com.demo.app', 'version_name': '2.1', 'name': 'Demo'}),
        'com.demo.app.apk': _apk_bytes(b'BASE'),
        'config.arm64_v8a.apk': _apk_bytes(b'S' * 5000),
        'config.xxhdpi.apk': _apk_bytes(b'D'),
        'Android/obb/com.demo.app/main.21.com.demo.app.obb': b'OBB' * 100,
    })


@pytest.fixture
def conv(tmp_path, monkeypatch):
    from tools import apk_convert

    monkeypatch.setattr(apk_convert, 'WORK_DIR', str(tmp_path / 'conv'))
    monkeypatch.setattr(apk_convert, 'KEY_DIR', str(tmp_path / 'keys'))
    return apk_convert


@pytest.fixture
def fake_java(conv, monkeypatch, tmp_path):
    """Stand-ins for `java -jar APKEditor.jar m` and apksigner sign/verify."""
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if '-version' in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='APKEditor version 1.4.9, ARSCLib')
        if 'm' in cmd:
            src = cmd[cmd.index('-i') + 1]
            with zipfile.ZipFile(cmd[cmd.index('-o') + 1], 'w') as z:
                for name in sorted(os.listdir(src)):
                    z.write(os.path.join(src, name), name)
            return subprocess.CompletedProcess(cmd, 0, stdout='Merged', stderr='')
        if 'sign' in cmd:
            with open(cmd[-1], 'rb') as src, open(cmd[cmd.index('--out') + 1], 'wb') as dst:
                dst.write(src.read())
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')
        if 'verify' in cmd:
            return subprocess.CompletedProcess(cmd, 0, stderr='', stdout=(
                'Verifies\nVerified using v1 scheme (JAR signing): false\n'
                'Verified using v2 scheme (APK Signature Scheme v2): true\n'
                'Verified using v3 scheme (APK Signature Scheme v3): true\n'))
        if '--version' in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout='0.0.0', stderr='')
        raise AssertionError(cmd)

    jre = tmp_path / 'java'
    jre.write_text('#!/bin/sh\n')
    jre.chmod(0o755)
    tools = tmp_path / 'tools'
    tools.mkdir()
    for jar in ('APKEditor.jar', 'apksigner.jar', 'apksig.jar'):
        (tools / jar).write_bytes(b'PK')
    monkeypatch.setenv('MOTOKU_JAVA_PATH', str(jre))
    monkeypatch.setenv('MOTOKU_APK_CONVERTER_DIR', str(tools))
    conv._apkeditor_version.cache_clear()
    monkeypatch.setattr(conv.subprocess, 'run', run)
    yield calls
    conv._apkeditor_version.cache_clear()


# ── inspection & extract ──

def test_inspect_reads_xapk_metadata_and_picks_base(conv, tmp_path):
    meta = conv.inspect(_xapk(tmp_path / 'a.xapk'))
    assert (meta['format'], meta['package'], meta['version'], meta['base']) == ('XAPK', 'com.demo.app', '2.1',
                                                                                 'com.demo.app.apk')
    assert len(meta['apks']) == 3 and len(meta['obbs']) == 1

    apks = _bundle(tmp_path / 'b.apks', {'toc.pb': b'', 'splits/base-master.apk': _apk_bytes(),
                                         'splits/base-xxhdpi.apk': _apk_bytes(b'X' * 9000)})
    meta = conv.inspect(apks)
    assert meta['format'] == 'APKS' and meta['base'] == 'splits/base-master.apk'


@pytest.mark.parametrize('members, message', [
    ({'readme.txt': b'x'}, 'Tidak ada file APK'),
    ({'../evil.apk': b'PK'}, 'zip-slip'),
    ({'/abs.apk': b'PK'}, 'zip-slip'),
])
def test_inspect_rejects_bad_archives(conv, tmp_path, members, message):
    with pytest.raises(ValueError, match=message):
        conv.inspect(_bundle(tmp_path / 'bad.zip', members))


def test_inspect_rejects_zip_bombs(conv, tmp_path, monkeypatch):
    monkeypatch.setenv('MOTOKU_APK_CONVERT_MAX_UNPACKED_MB', '1')
    path = tmp_path / 'bomb.xapk'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('base.apk', b'\0' * (2 * 1048576))
    assert path.stat().st_size < 100_000
    with pytest.raises(ValueError, match='melebihi batas'):
        conv.inspect(str(path))


def test_import_validates_extension_and_magic(conv, tmp_path):
    for name, data, msg in [('x.apk', b'PK\x03\x04', 'Hanya file'), ('x.xapk', b'nope', 'bukan arsip'),
                            ('x.apkm', b'\x00enc', 'terenkripsi')]:
        path = tmp_path / 'f'
        path.write_bytes(data)
        with pytest.raises(ValueError, match=msg):
            conv.import_file(str(path), name)


def test_extract_mode_keeps_original_files_and_cleans_up(conv, tmp_path):
    convert_id, name = conv.import_file(_xapk(tmp_path / 'a.xapk'), 'demo.xapk')
    result = conv.convert(convert_id, name, 'extract')
    kinds = {f['name']: f['kind'] for f in result['files']}
    assert kinds == {'com.demo.app.apk': 'base', 'config.arm64_v8a.apk': 'split', 'config.xxhdpi.apk': 'split',
                     'main.21.com.demo.app.obb': 'obb'}
    assert result['primary'] == 'com.demo.app.apk' and result['split_count'] == 2 and result['obb_count'] == 1
    with zipfile.ZipFile(conv.file_path(convert_id, 'com.demo.app.apk')) as z:
        assert z.read('classes.dex').endswith(b'BASE')
    assert sorted(os.listdir(os.path.join(conv.WORK_DIR, convert_id))) == ['in', 'out']
    assert os.listdir(os.path.join(conv.WORK_DIR, convert_id, 'in')) == []  # input deleted
    assert conv.file_path(convert_id, '../in/demo.xapk') is None
    assert result['signer_sha256'] is None


# ── merge & signing ──

def test_merge_mode_runs_apkeditor_then_apksigner(conv, fake_java, tmp_path):
    assert conv.engine_status()['merge'] is True
    convert_id, name = conv.import_file(_xapk(tmp_path / 'a.xapk'), 'demo.xapk')
    result = conv.convert(convert_id, name, 'merge')

    merge_cmd = next(c for c in fake_java if 'm' in c)
    assert '-clean-meta' in merge_cmd
    sign_cmd = next(c for c in fake_java if 'sign' in c)
    assert sign_cmd[sign_cmd.index('--key') + 1].endswith(conv.KEY_FILE)
    assert result['primary'] == 'com.demo.app_2.1-merged-signed.apk'
    assert [f['kind'] for f in result['files']] == ['merged', 'obb']
    assert result['signature_schemes'] == ['v2', 'v3']
    assert re.fullmatch(r'[0-9a-f]{64}', result['signer_sha256'])
    with zipfile.ZipFile(conv.file_path(convert_id, result['primary'])) as z:
        assert 'base.apk' in z.namelist()  # the base was renamed for APKEditor
    assert not os.path.exists(os.path.join(conv.WORK_DIR, convert_id, 'work'))


def test_signing_key_is_private_and_reused(conv):
    key, cert = conv.signing_key()
    assert os.stat(key).st_mode & 0o777 == 0o600 and os.stat(conv.KEY_DIR).st_mode & 0o777 == 0o700
    first = conv.signing_fingerprint()
    assert conv.signing_key() == (key, cert) and conv.signing_fingerprint() == first


def test_merge_failure_is_reported_and_input_removed(conv, fake_java, tmp_path, monkeypatch):
    def broken(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='Exception: invalid split\n')
    monkeypatch.setattr(conv.subprocess, 'run', broken)
    convert_id, name = conv.import_file(_xapk(tmp_path / 'a.xapk'), 'demo.xapk')
    with pytest.raises(RuntimeError, match='APKEditor merge gagal.*invalid split'):
        conv.convert(convert_id, name, 'merge')
    assert os.listdir(os.path.join(conv.WORK_DIR, convert_id, 'in')) == []


@pytest.mark.skipif(not __import__('tools.apk_convert', fromlist=['x']).engine_status()['merge'],
                    reason='Java/APKEditor/apksigner tidak terpasang')
def test_real_toolchain_merges_and_signs(conv, tmp_path):
    """Real APKEditor + apksigner on a real APK (MOTOKU_TEST_APK), checked with apksigner verify."""
    java, tools = conv.java_path(), conv.tools_dir()
    sample = os.environ.get('MOTOKU_TEST_APK')
    if not sample:
        pytest.skip('set MOTOKU_TEST_APK to a real .apk to run this test')
    bundle = _bundle(tmp_path / 'real.xapk', {'manifest.json': json.dumps({'package_name': 'x.y'}),
                                              'x.y.apk': open(sample, 'rb').read()})
    convert_id, name = conv.import_file(bundle, 'real.xapk')
    result = conv.convert(convert_id, name, 'merge')
    out = subprocess.run(conv._apksigner_cmd(java, tools) + ['verify', conv.file_path(convert_id, result['primary'])],
                         capture_output=True, text=True)
    assert out.returncode == 0 and result['signature_schemes']


# ── routes ──

def test_converter_route_upload_download_and_scan(client, conv, fake_java, tmp_path, monkeypatch):
    from tools import apk_tool

    with open(_xapk(tmp_path / 'a.xapk'), 'rb') as fh:
        resp = client.post('/apk-converter', data={'mode': 'merge', 'bundle': (fh, 'demo.xapk')},
                           content_type='multipart/form-data')
    assert resp.status_code == 302
    page = client.get(resp.headers['Location']).get_data(as_text=True)
    assert 'APK hasil merge' in page and 'com.demo.app_2.1-merged-signed.apk' in page

    url = re.search(r'href="(/apk-converter/[0-9a-f]{32}/file/com.demo.app_2.1-merged-signed.apk)"', page).group(1)
    got = client.get(url)
    assert got.status_code == 200 and 'attachment' in got.headers['Content-Disposition']
    assert got.mimetype == 'application/vnd.android.package-archive'

    monkeypatch.setattr(apk_tool, 'WORK_DIR', str(tmp_path / 'apk'))
    monkeypatch.setattr(apk_tool, 'engine_status', lambda: {'available': True, 'version': 'x', 'rules': True})
    monkeypatch.setattr(apk_tool, 'scan', lambda report_id, filename: {'file_name': filename})
    convert_id = url.split('/')[2]
    scan = client.post(f'/apk-converter/{convert_id}/scan', data={'file': 'com.demo.app_2.1-merged-signed.apk'})
    assert scan.status_code == 302 and '/apk?job=' in scan.headers['Location']
    assert client.get(f'/apk-converter/{convert_id}/file/..%2Fin%2Fdemo.xapk').status_code == 404


def test_converter_route_errors(client, conv, monkeypatch):
    monkeypatch.setattr(conv, 'java_path', lambda: None)
    resp = client.post('/apk-converter', data={'mode': 'merge', 'bundle': (io.BytesIO(b'PK\x03\x04'), 'a.xapk')},
                       content_type='multipart/form-data')
    assert resp.status_code == 503 and 'Java' in resp.get_data(as_text=True)

    resp = client.post('/apk-converter', data={'mode': 'extract', 'bundle': (io.BytesIO(b'hello'), 'a.xapk')},
                       content_type='multipart/form-data')
    assert resp.status_code == 400 and 'bukan arsip' in resp.get_data(as_text=True)
    assert client.post('/apk-converter', data={'mode': 'zzz'}).status_code == 400
    assert b'APK Converter' in client.get('/').data


def test_downloader_bundle_can_be_sent_to_converter(client, conv, tmp_path, monkeypatch):
    from tools import apk_download

    monkeypatch.setattr(apk_download, 'WORK_DIR', str(tmp_path / 'dl'))
    download_id = apk_download.new_download_id()
    out = os.path.join(apk_download.WORK_DIR, download_id, 'out')
    _xapk(os.path.join(out, 'com.demo.app.xapk'))
    resp = client.post(f'/apk-converter/from-download/{download_id}',
                       data={'file': 'com.demo.app.xapk', 'mode': 'extract'})
    assert resp.status_code == 302
    page = client.get(resp.headers['Location']).get_data(as_text=True)
    assert 'config.arm64_v8a.apk' in page and 'main.21.com.demo.app.obb' in page
    assert client.post(f'/apk-converter/from-download/{download_id}',
                       data={'file': '../../x', 'mode': 'extract'}).status_code == 404
