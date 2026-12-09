"""APK Converter: turn XAPK / APKS / APKM bundles into installable APKs.

Two modes:

* ``extract`` — pure Python. Unpacks the base APK, every split APK and any OBB
  expansion files as separate files. Original signatures stay intact, which is
  what forensics wants, but a base APK alone may not install if the app needs
  its splits.
* ``merge``  — APKEditor merges base + splits into one universal APK, then
  apksigner re-signs it with a per-server key (generated once, kept in
  ``data/apk_signing/``). The signature therefore differs from the store's:
  the result cannot update an app installed from Google Play.

Work files live in ``data/apk_convert/<convert_id>/`` (git-ignored).
"""

import datetime
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import uuid
import zipfile

from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK_DIR = os.environ.get('MOTOKU_APK_CONVERT_DIR') or os.path.join(BASE_DIR, 'data', 'apk_convert')
KEY_DIR = os.environ.get('MOTOKU_APK_SIGNING_DIR') or os.path.join(BASE_DIR, 'data', 'apk_signing')

BUNDLE_EXT = ('.xapk', '.apks', '.apkm', '.zip')
MODES = {'extract': 'Ekstrak (base + split + OBB)', 'merge': 'Merge jadi 1 APK + tanda tangan ulang'}
CONVERT_ID_RE = re.compile(r'^[0-9a-f]{32}$')
MAX_ENTRIES = 5000
KEY_FILE, CERT_FILE = 'motoku-signing.pk8', 'motoku-signing.x509.pem'
_key_lock = threading.Lock()


# ── toolchain ──
def java_path():
    """$MOTOKU_JAVA_PATH, then motoku/bin/jre (install script), then PATH."""
    for path in (os.environ.get('MOTOKU_JAVA_PATH'), os.path.join(BASE_DIR, 'bin', 'jre', 'bin', 'java'),
                 shutil.which('java')):
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def tools_dir():
    """Directory holding APKEditor.jar, apksigner.jar and apksig.jar."""
    for path in (os.environ.get('MOTOKU_APK_CONVERTER_DIR'), os.path.join(BASE_DIR, 'bin', 'apk-converter'),
                 '/usr/local/share/apk-converter'):
        if path and all(os.path.isfile(os.path.join(path, jar))
                        for jar in ('APKEditor.jar', 'apksigner.jar', 'apksig.jar')):
            return path
    return None


def _apksigner_cmd(java, tools):
    classpath = os.pathsep.join(os.path.join(tools, jar) for jar in ('apksigner.jar', 'apksig.jar'))
    return [java, '-cp', classpath, 'com.android.apksigner.ApkSignerTool']


@functools.lru_cache(maxsize=4)
def _apkeditor_version(java, tools):
    try:
        out = subprocess.run([java, '-jar', os.path.join(tools, 'APKEditor.jar'), '-version'],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r'APKEditor version (\S+)', out.stdout + out.stderr)
    return match.group(1).rstrip(',') if match else None


def engine_status():
    java, tools = java_path(), tools_dir()
    version = _apkeditor_version(java, tools) if java and tools else None
    return {'extract': True, 'merge': bool(version), 'java': bool(java), 'tools': bool(tools),
            'apkeditor': version}


# ── signing key ──
def signing_key():
    """Paths of the per-server signing key (PKCS#8 DER) and certificate, created on first use."""
    key_path, cert_path = os.path.join(KEY_DIR, KEY_FILE), os.path.join(KEY_DIR, CERT_FILE)
    with _key_lock:
        if os.path.isfile(key_path) and os.path.isfile(cert_path):
            return key_path, cert_path
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Motoku APK Converter'),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Motoku')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365 * 30))
                .sign(key, hashes.SHA256()))
        der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        for path, data in ((key_path, der), (cert_path, cert.public_bytes(serialization.Encoding.PEM))):
            fd = os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as fh:
                fh.write(data)
            os.replace(path + '.tmp', path)
        return key_path, cert_path


def signing_fingerprint():
    """SHA-256 of the signing certificate (DER), or None before the first merge."""
    cert_path = os.path.join(KEY_DIR, CERT_FILE)
    if not os.path.isfile(cert_path):
        return None
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    with open(cert_path, 'rb') as fh:
        return x509.load_pem_x509_certificate(fh.read()).fingerprint(hashes.SHA256()).hex()


# ── storage ──
def _convert_dir(convert_id):
    if not CONVERT_ID_RE.match(convert_id or ''):
        raise ValueError('ID konversi tidak valid')
    return os.path.join(WORK_DIR, convert_id)


def _check_bundle(filename, head):
    filename = secure_filename(filename or '') or 'bundle.xapk'
    if not filename.lower().endswith(BUNDLE_EXT):
        raise ValueError('Hanya file .xapk, .apks, .apkm atau .zip yang didukung')
    if not head.startswith(b'PK\x03\x04'):
        if filename.lower().endswith('.apkm'):
            raise ValueError('APKM terenkripsi (format lama APKMirror) tidak didukung')
        raise ValueError('File bukan arsip ZIP yang valid')
    return filename


def _new_convert_dir():
    convert_id = uuid.uuid4().hex
    os.makedirs(os.path.join(_convert_dir(convert_id), 'in'), exist_ok=True)
    os.makedirs(os.path.join(_convert_dir(convert_id), 'out'), exist_ok=True)
    return convert_id


def save_upload(upload):
    head = upload.stream.read(4)
    upload.stream.seek(0)
    filename = _check_bundle(upload.filename, head)
    convert_id = _new_convert_dir()
    upload.save(os.path.join(_convert_dir(convert_id), 'in', filename))
    return convert_id, filename


def import_file(path, filename):
    """Copy a bundle already on disk (e.g. from the APK Downloader) in for conversion."""
    with open(path, 'rb') as fh:
        head = fh.read(4)
    filename = _check_bundle(filename, head)
    convert_id = _new_convert_dir()
    shutil.copyfile(path, os.path.join(_convert_dir(convert_id), 'in', filename))
    return convert_id, filename


def file_path(convert_id, name):
    """Absolute path of an output file, only if it is one of the listed outputs."""
    out = os.path.join(_convert_dir(convert_id), 'out')
    if not os.path.isdir(out) or name not in os.listdir(out):
        return None
    return os.path.join(out, name)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


# ── bundle inspection ──
def _unpack_limit():
    return int(os.environ.get('MOTOKU_APK_CONVERT_MAX_UNPACKED_MB', '2048')) * 1048576


def _read_metadata(zf):
    """Package / version / app name from an XAPK manifest.json or APKM info.json."""
    names = set(zf.namelist())
    for member in ('manifest.json', 'info.json'):
        if member in names and zf.getinfo(member).file_size < 1048576:
            try:
                meta = json.loads(zf.read(member).decode('utf-8', 'replace'))
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(meta, dict):
                return {'package': meta.get('package_name') or meta.get('pname'),
                        'version': meta.get('version_name') or meta.get('release_version'),
                        'app_name': meta.get('name') or meta.get('app_name'),
                        'format': 'XAPK' if member == 'manifest.json' else 'APKM'}
    if 'toc.pb' in names:
        return {'package': None, 'version': None, 'app_name': None, 'format': 'APKS'}
    return {'package': None, 'version': None, 'app_name': None, 'format': 'ZIP'}


def _is_base(name, package):
    base = os.path.basename(name).lower()
    return base in {'base.apk', 'base-master.apk'} or (package and base == f'{package}.apk'.lower())


def inspect(bundle):
    """List the APKs / OBBs inside a bundle, refusing unsafe or oversized archives."""
    try:
        zf = zipfile.ZipFile(bundle)
    except zipfile.BadZipFile:
        raise ValueError('Arsip ZIP rusak atau tidak valid') from None
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_ENTRIES:
            raise ValueError('Arsip berisi terlalu banyak file')
        if sum(i.file_size for i in infos) > _unpack_limit():
            raise ValueError(f'Isi arsip melebihi batas {_unpack_limit() // 1048576} MB setelah diekstrak')
        meta = _read_metadata(zf)
        apks, obbs = [], []
        for info in infos:
            name = info.filename.replace('\\', '/')
            if name.startswith('/') or '..' in name.split('/'):
                raise ValueError('Arsip berisi path berbahaya (zip-slip)')
            lower = name.lower()
            if lower.endswith('.apk'):
                apks.append(info)
            elif lower.endswith('.obb'):
                obbs.append(info)
    if not apks:
        raise ValueError('Tidak ada file APK di dalam arsip')
    base = [i for i in apks if _is_base(i.filename, meta['package'])]
    if not base:
        # Plain XAPKs name the base after the package; otherwise the biggest APK is the base.
        base = [max(apks, key=lambda i: i.file_size)]
    meta.update(base=base[0].filename, apks=[i.filename for i in apks], obbs=[i.filename for i in obbs])
    return meta


def _unique(out, name):
    stem, ext = os.path.splitext(secure_filename(name) or 'file')
    candidate, n = stem + ext, 1
    while os.path.exists(os.path.join(out, candidate)):
        n += 1
        candidate = f'{stem}-{n}{ext}'
    return candidate


def _extract(bundle, members, out, rename=None):
    """Copy archive members flat into ``out``. Returns {member: written name}."""
    written = {}
    with zipfile.ZipFile(bundle) as zf:
        for member in members:
            name = _unique(out, (rename or {}).get(member) or os.path.basename(member))
            with zf.open(member) as src, open(os.path.join(out, name), 'wb') as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            written[member] = name
    return written


# ── conversion ──
def _stem(meta, filename):
    stem = meta.get('package') or os.path.splitext(filename)[0]
    if meta.get('version'):
        stem += f'_{meta["version"]}'
    return secure_filename(stem) or 'app'


def _run(cmd, timeout, what):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'{what} melewati batas waktu {timeout} detik') from None
    output = (proc.stdout + '\n' + proc.stderr).strip()
    if proc.returncode != 0:
        detail = next((line.strip() for line in reversed(output.splitlines()) if line.strip()), '')
        raise RuntimeError(f'{what} gagal (exit {proc.returncode}): {detail[:300]}')
    return output


def _merge(bundle, meta, work, out, filename, timeout):
    java, tools = java_path(), tools_dir()
    if not (java and tools):
        raise RuntimeError('Mode merge butuh Java + APKEditor/apksigner (jalankan scripts/install_apk_converter.sh)')
    splits = os.path.join(work, 'splits')
    os.makedirs(splits, exist_ok=True)
    # Keep the base recognisable for APKEditor; splits keep their own names.
    rename = {meta['base']: 'base.apk'}
    _extract(bundle, meta['apks'], splits, rename)

    merged = os.path.join(work, 'merged-unsigned.apk')
    log = _run([java, '-jar', os.path.join(tools, 'APKEditor.jar'), 'm', '-i', splits, '-o', merged,
                '-f', '-clean-meta'], timeout, 'APKEditor merge')
    if not os.path.isfile(merged):
        raise RuntimeError('APKEditor tidak menghasilkan APK')

    key_path, cert_path = signing_key()
    name = _unique(out, _stem(meta, filename) + '-merged-signed.apk')
    signed = os.path.join(out, name)
    _run(_apksigner_cmd(java, tools) + ['sign', '--key', key_path, '--cert', cert_path,
                                        '--out', signed, merged], timeout, 'apksigner sign')
    verify = _run(_apksigner_cmd(java, tools) + ['verify', '--verbose', signed], timeout, 'apksigner verify')
    if os.path.exists(signed + '.idsig'):
        os.remove(signed + '.idsig')
    schemes = sorted(set(re.findall(r'Verified using (v[\d.]+) scheme[^:]*: true', verify)))
    return name, schemes, (log + '\n' + verify).splitlines()[-25:]


def convert(convert_id, filename, mode, timeout=None):
    """Run one conversion job. Returns the result shown on the converter page."""
    if mode not in MODES:
        raise ValueError('Mode tidak dikenal')
    directory = _convert_dir(convert_id)
    bundle = os.path.join(directory, 'in', secure_filename(filename))
    out = os.path.join(directory, 'out')
    work = os.path.join(directory, 'work')
    timeout = timeout or int(os.environ.get('MOTOKU_APK_CONVERT_TIMEOUT', '600'))
    try:
        meta = inspect(bundle)
        roles = {}
        schemes, log, primary = [], [], None
        if mode == 'extract':
            written = _extract(bundle, meta['apks'], out)
            for member, name in written.items():
                roles[name] = 'base' if member == meta['base'] else 'split'
            primary = written[meta['base']]
        else:
            primary, schemes, log = _merge(bundle, meta, work, out, filename, timeout)
            roles[primary] = 'merged'
        for name in _extract(bundle, meta['obbs'], out).values():
            roles[name] = 'obb'
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if os.path.exists(bundle):
            os.remove(bundle)

    order = {'merged': 0, 'base': 1, 'split': 2, 'obb': 3}
    files = sorted(({'name': name, 'kind': kind, 'size': os.path.getsize(os.path.join(out, name)),
                     'sha256': _sha256(os.path.join(out, name))} for name, kind in roles.items()),
                   key=lambda f: (order[f['kind']], f['name']))
    return {'convert_id': convert_id, 'mode': mode, 'mode_label': MODES[mode], 'input': filename,
            'format': meta['format'], 'package': meta['package'], 'version': meta['version'],
            'app_name': meta['app_name'], 'split_count': max(len(meta['apks']) - 1, 0),
            'obb_count': len(meta['obbs']), 'files': files, 'primary': primary,
            'signature_schemes': schemes,
            'signer_sha256': signing_fingerprint() if mode == 'merge' else None, 'log': log}
