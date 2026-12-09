"""APK Downloader: fetch an Android app by package name / store URL, or from a
direct .apk link, so it can be downloaded or handed to the APK Scanner.

Store downloads use apkeep (github.com/EFForg/apkeep): APKPure needs no account,
Google Play needs MOTOKU_GPLAY_EMAIL plus MOTOKU_GPLAY_AAS_TOKEN (or
MOTOKU_GPLAY_AUTH_TOKEN). Files land in ``data/apk_downloads/<download_id>/`` —
a temporary, git-ignored working folder.
"""

import functools
import hashlib
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import uuid
import zipfile
from urllib.parse import parse_qs, urljoin, urlparse

import requests
from werkzeug.utils import secure_filename

from tools import apk_tool

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK_DIR = os.environ.get('MOTOKU_APK_DOWNLOAD_DIR') or os.path.join(BASE_DIR, 'data', 'apk_downloads')

SOURCES = {'apk-pure': 'APKPure', 'google-play': 'Google Play', 'url': 'URL langsung'}
PACKAGE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$')
VERSION_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._\-+]{0,63}$')
DOWNLOAD_ID_RE = re.compile(r'^[0-9a-f]{32}$')
PACKAGE_EXT = ('.apk', '.xapk', '.apks')
UA = {'User-Agent': 'Mozilla/5.0 (Motoku APK Downloader)'}
MAX_REDIRECTS = 5


# ── engine & configuration ──
def apkeep_path():
    """apkeep binary: $MOTOKU_APKEEP_PATH, then PATH, then motoku/bin/apkeep."""
    for path in (os.environ.get('MOTOKU_APKEEP_PATH'), shutil.which('apkeep'),
                 os.path.join(BASE_DIR, 'bin', 'apkeep')):
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


@functools.lru_cache(maxsize=4)
def _version(path):
    try:
        out = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.replace('apkeep', '').strip() or None


def gplay_credentials():
    email = os.environ.get('MOTOKU_GPLAY_EMAIL', '').strip()
    aas = os.environ.get('MOTOKU_GPLAY_AAS_TOKEN', '').strip()
    auth = os.environ.get('MOTOKU_GPLAY_AUTH_TOKEN', '').strip()
    if email and (aas or auth):
        return {'email': email, 'aas_token': aas, 'auth_token': auth}
    return None


def engine_status():
    path = apkeep_path()
    return {'apkeep': bool(path), 'version': _version(path) if path else None,
            'google_play': bool(path and gplay_credentials())}


def source_available(source):
    status = engine_status()
    return {'apk-pure': status['apkeep'], 'google-play': status['google_play'], 'url': True}.get(source, False)


# ── input parsing ──
def parse_target(text, source='auto'):
    """Turn user input into ``{'source', 'package', 'version', 'url'}``.

    Accepts ``com.example.app``, ``com.example.app@1.2.3``, a Play Store or APKPure
    URL, or any other http(s) URL (downloaded as-is with source ``url``).
    """
    text = (text or '').strip()
    source = source or 'auto'
    if source not in SOURCES and source != 'auto':
        raise ValueError('Sumber tidak dikenal')
    if not text:
        raise ValueError('Masukkan nama package, URL Play Store/APKPure, atau URL file .apk')

    package = version = None
    store_hint = None
    if re.match(r'^https?://', text, re.I):
        parsed = urlparse(text)
        host = (parsed.hostname or '').lower()
        if host == 'play.google.com':
            package = (parse_qs(parsed.query).get('id') or [''])[0]
            store_hint = 'google-play'
        elif host == 'apkpure.com' or host.endswith(('.apkpure.com', 'apkpure.net')):
            package = next((seg for seg in reversed(parsed.path.split('/')) if PACKAGE_RE.match(seg)), None)
            store_hint = 'apk-pure'
        else:
            if source not in ('auto', 'url'):
                raise ValueError('URL selain Play Store/APKPure hanya bisa diunduh dengan sumber "URL langsung"')
            return {'source': 'url', 'package': None, 'version': None, 'url': text}
        if not package or not PACKAGE_RE.match(package):
            raise ValueError('Nama package tidak ditemukan di URL tersebut')
    else:
        package, _, version = text.partition('@')
        version = version.strip() or None
        package = package.strip()
        if not PACKAGE_RE.match(package):
            raise ValueError('Format nama package tidak valid (contoh: com.whatsapp)')
        if version and not VERSION_RE.match(version):
            raise ValueError('Format versi tidak valid')

    if source == 'url':
        raise ValueError('Sumber "URL langsung" membutuhkan URL file .apk')
    if source == 'auto':
        source = 'google-play' if store_hint == 'google-play' and gplay_credentials() else 'apk-pure'
    if source == 'google-play' and version:
        raise ValueError('Google Play tidak menyediakan versi lama — pakai APKPure untuk versi tertentu')
    return {'source': source, 'package': package, 'version': version, 'url': None}


def label(target):
    if target['source'] == 'url':
        return target['url'][:120]
    return target['package'] + (f'@{target["version"]}' if target.get('version') else '')


# ── storage ──
def _download_dir(download_id):
    if not DOWNLOAD_ID_RE.match(download_id or ''):
        raise ValueError('ID unduhan tidak valid')
    return os.path.join(WORK_DIR, download_id)


def new_download_id():
    download_id = uuid.uuid4().hex
    os.makedirs(os.path.join(_download_dir(download_id), 'out'), exist_ok=True)
    return download_id


def file_path(download_id, name):
    """Absolute path of a downloaded file, only if it is one of the listed outputs."""
    out = os.path.join(_download_dir(download_id), 'out')
    if name not in {f['name'] for f in _collect(out)}:
        return None
    return os.path.join(out, name)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _collect(out):
    files = []
    for root, _dirs, names in os.walk(out):
        for name in sorted(names):
            if not name.lower().endswith(PACKAGE_EXT):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, out)
            kind = 'xapk' if name.lower().endswith(('.xapk', '.apks')) else ('split' if os.sep in rel else 'apk')
            files.append({'name': rel, 'size': os.path.getsize(path), 'sha256': _sha256(path), 'kind': kind})
    return files


def _extract_base(bundle, out, package):
    """Pull the base APK out of an XAPK/APKS bundle so it can be scanned."""
    limit = apk_tool.max_upload_bytes()
    with zipfile.ZipFile(bundle) as zf:
        apks = [i for i in zf.infolist() if i.filename.lower().endswith('.apk') and not i.is_dir()]
        if not apks:
            return None
        preferred = {'base.apk', f'{package}.apk'.lower()} if package else {'base.apk'}
        member = next((i for i in apks if os.path.basename(i.filename).lower() in preferred),
                      max(apks, key=lambda i: i.file_size))
        if member.file_size > limit:
            raise RuntimeError('APK di dalam bundle melebihi batas ukuran')
        stem = os.path.splitext(os.path.basename(bundle))[0]
        target = os.path.join(out, f'{stem}.base.apk')
        with zf.open(member) as src, open(target, 'wb') as dst:
            shutil.copyfileobj(src, dst)
    return os.path.basename(target)


def _scan_candidate(files, out, package):
    """The file the APK Scanner should receive: a plain APK, else the bundle's base APK."""
    apks = [f for f in files if f['kind'] == 'apk']
    if apks:
        return max(apks, key=lambda f: f['size'])['name']
    splits = [f for f in files if f['kind'] == 'split']
    if splits:
        preferred = {'base.apk', f'{package}.apk'} if package else {'base.apk'}
        pick = next((f for f in splits if os.path.basename(f['name']) in preferred), None)
        return (pick or max(splits, key=lambda f: f['size']))['name']
    for f in files:
        if f['kind'] == 'xapk':
            return _extract_base(os.path.join(out, f['name']), out, package)
    return None


# ── sources ──
def _explain(output):
    """Turn apkeep's output into a short Indonesian error message."""
    low = output.lower()
    if 'internetpositif' in low or 'hostname mismatch' in low or 'certificate' in low:
        return ('Koneksi TLS ke server sumber gagal (sertifikat tidak valid) — kemungkinan domain diblokir '
                'DNS/ISP (mis. Internet Positif) di jaringan server ini')
    if 'could not log in to google play' in low:
        return 'Login Google Play gagal — periksa MOTOKU_GPLAY_EMAIL dan token'
    if 'invalid app response' in low:
        return 'Aplikasi tidak tersedia di sumber ini (atau dibatasi wilayah/perangkat)'
    if 'could not get download url' in low or 'invalid response' in low:
        return 'Aplikasi atau versi tersebut tidak ditemukan di sumber'
    if 'specific versions can not be downloaded' in low:
        return 'Google Play tidak menyediakan versi lama'
    return 'Unduhan gagal — lihat log'


def _run_apkeep(target, directory, out, timeout):
    binary = apkeep_path()
    if not binary:
        raise RuntimeError('Binary apkeep tidak ditemukan (jalankan scripts/install_apkeep.sh)')
    app = label(target)
    cmd = [binary, '-a', app, '-d', target['source']]
    ini = None
    if target['source'] == 'apk-pure':
        cmd += ['-o', 'acknowledge_dangers=true']
    elif target['source'] == 'google-play':
        creds = gplay_credentials()
        if not creds:
            raise RuntimeError('Kredensial Google Play belum diset (MOTOKU_GPLAY_EMAIL + token)')
        # Credentials go through an owner-only ini file, never argv (visible in `ps`).
        ini = os.path.join(directory, 'apkeep.ini')
        lines = ['[google]', f'email = {creds["email"]}']
        lines.append(f'aas_token = {creds["aas_token"]}' if creds['aas_token'] else f'auth_token = {creds["auth_token"]}')
        fd = os.open(ini, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as fh:
            fh.write('\n'.join(lines) + '\n')
        cmd += ['-i', ini, '-o', 'split_apk=true', '--accept-tos']
    cmd.append(out)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=directory)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'apkeep melewati batas waktu {timeout} detik') from None
    finally:
        if ini and os.path.exists(ini):
            os.remove(ini)
    return (proc.stdout + '\n' + proc.stderr).strip()


def _assert_public(host):
    """Refuse hosts that resolve to private, loopback, link-local or reserved addresses (SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError(f'Host {host} tidak dapat di-resolve') from None
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split('%')[0]).is_global:
            raise ValueError('URL mengarah ke alamat internal/privat — ditolak')


def _filename_from(resp, url):
    disposition = resp.headers.get('Content-Disposition', '')
    match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disposition, re.I)
    name = secure_filename(match.group(1) if match else os.path.basename(urlparse(url).path)) or 'download.apk'
    return name if name.lower().endswith(PACKAGE_EXT) else name + '.apk'


def _fetch_url(url, out, timeout):
    """Download a direct link, checking every redirect hop against _assert_public."""
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            raise ValueError('URL harus http(s)')
        _assert_public(parsed.hostname)
        resp = requests.get(url, headers=UA, stream=True, timeout=(10, timeout), allow_redirects=False)
        if resp.is_redirect:
            url = urljoin(url, resp.headers.get('Location', ''))
            resp.close()
            continue
        break
    else:
        raise ValueError('Terlalu banyak redirect')
    resp.raise_for_status()

    limit = apk_tool.max_upload_bytes()
    path = os.path.join(out, _filename_from(resp, url))
    written = 0
    with resp, open(path, 'wb') as fh:
        for chunk in resp.iter_content(1 << 16):
            written += len(chunk)
            if written > limit:
                fh.close()
                os.remove(path)
                raise ValueError(f'File melebihi batas {limit // 1048576} MB')
            fh.write(chunk)
    with open(path, 'rb') as fh:
        if fh.read(4) != b'PK\x03\x04':
            os.remove(path)
            raise ValueError('File yang diunduh bukan APK/XAPK (bukan arsip ZIP)')


def download(download_id, target, timeout=None):
    """Run one download job. Returns the result shown on the downloader page."""
    directory = _download_dir(download_id)
    out = os.path.join(directory, 'out')
    os.makedirs(out, exist_ok=True)
    timeout = timeout or int(os.environ.get('MOTOKU_APK_DOWNLOAD_TIMEOUT', '600'))

    log = ''
    if target['source'] == 'url':
        _fetch_url(target['url'], out, timeout)
    else:
        log = _run_apkeep(target, directory, out, timeout)

    files = _collect(out)
    if not files:
        detail = next((line.strip() for line in reversed(log.splitlines())
                       if line.strip() and not line.startswith('note:')), '')
        raise RuntimeError(_explain(log) + (f' · {detail[:200]}' if detail else ''))
    scan_file = _scan_candidate(files, out, target.get('package'))
    if scan_file and scan_file not in {f['name'] for f in files}:
        files = _collect(out)  # base APK extracted from a bundle
    return {'download_id': download_id, 'source': target['source'], 'source_label': SOURCES[target['source']],
            'package': target.get('package'), 'version': target.get('version'), 'url': target.get('url'),
            'files': files, 'scan_file': scan_file, 'log': log.splitlines()[-20:]}
