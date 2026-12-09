"""APK Decompiler: run jadx on an APK/DEX and browse the result in the web UI.

jadx (github.com/skylot/jadx, Apache-2.0) writes Java sources to ``out/sources``
and decoded resources (readable AndroidManifest.xml, res/, assets/) to
``out/resources``. Everything lives in ``data/apk_decompile/<decompile_id>/``
(git-ignored); the input sample is deleted once jadx finishes.

The decompiled code comes from untrusted samples: it is only ever returned as
JSON text (rendered with textContent / highlight.js) or as a download.
"""

import functools
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
import zipfile

from werkzeug.utils import secure_filename

from tools import apk_convert

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK_DIR = os.environ.get('MOTOKU_APK_DECOMPILE_DIR') or os.path.join(BASE_DIR, 'data', 'apk_decompile')

ALLOWED_EXT = ('.apk', '.dex', '.jar', '.aar', '.xapk', '.apks')
DECOMPILE_ID_RE = re.compile(r'^[0-9a-f]{32}$')
MAX_VIEW_BYTES = 2 * 1048576
MAX_LIST = 3000
SEARCH_LIMIT = 300
SEARCH_SECONDS = 15
LANGUAGES = {'.java': 'java', '.kt': 'kotlin', '.xml': 'xml', '.json': 'json', '.properties': 'ini',
             '.yml': 'yaml', '.yaml': 'yaml', '.js': 'javascript', '.html': 'xml', '.css': 'css',
             '.smali': 'plaintext', '.txt': 'plaintext', '.pro': 'plaintext', '.MF': 'plaintext'}
_export_lock = threading.Lock()


# ── engine ──
def jadx_jar():
    for path in (os.environ.get('MOTOKU_JADX_JAR'), os.path.join(BASE_DIR, 'bin', 'jadx', 'jadx.jar'),
                 '/usr/local/share/jadx/jadx.jar'):
        if path and os.path.isfile(path):
            return path
    return None


def _jadx_cmd(java, jar):
    xmx = os.environ.get('MOTOKU_JADX_XMX', '2g')
    if not re.fullmatch(r'\d+[mMgG]', xmx):
        xmx = '2g'
    return [java, f'-Xmx{xmx}', '-cp', jar, 'jadx.cli.JadxCLI']


@functools.lru_cache(maxsize=4)
def _version(java, jar):
    try:
        out = subprocess.run(_jadx_cmd(java, jar) + ['--version'], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip().splitlines()[-1] if out.returncode == 0 and out.stdout.strip() else None


def engine_status():
    java, jar = apk_convert.java_path(), jadx_jar()
    version = _version(java, jar) if java and jar else None
    return {'available': bool(version), 'java': bool(java), 'jadx': bool(jar), 'version': version}


# ── storage ──
def _decompile_dir(decompile_id):
    if not DECOMPILE_ID_RE.match(decompile_id or ''):
        raise ValueError('ID decompile tidak valid')
    return os.path.join(WORK_DIR, decompile_id)


def _check_sample(filename, head):
    filename = secure_filename(filename or '') or 'sample.apk'
    if not filename.lower().endswith(ALLOWED_EXT):
        raise ValueError('Hanya file .apk, .dex, .jar, .aar, .xapk atau .apks yang didukung')
    if not (head.startswith(b'PK\x03\x04') or head.startswith(b'dex\n')):
        raise ValueError('File bukan APK/ZIP atau DEX yang valid')
    return filename


def _new_dir():
    decompile_id = uuid.uuid4().hex
    os.makedirs(os.path.join(_decompile_dir(decompile_id), 'in'), exist_ok=True)
    return decompile_id


def save_upload(upload):
    head = upload.stream.read(4)
    upload.stream.seek(0)
    filename = _check_sample(upload.filename, head)
    decompile_id = _new_dir()
    upload.save(os.path.join(_decompile_dir(decompile_id), 'in', filename))
    return decompile_id, filename


def import_file(path, filename):
    """Copy a sample already on disk (APK Downloader / Converter output) in for decompiling."""
    with open(path, 'rb') as fh:
        head = fh.read(4)
    filename = _check_sample(filename, head)
    decompile_id = _new_dir()
    shutil.copyfile(path, os.path.join(_decompile_dir(decompile_id), 'in', filename))
    return decompile_id, filename


def _out_dir(decompile_id):
    out = os.path.join(_decompile_dir(decompile_id), 'out')
    if not os.path.isdir(out):
        raise FileNotFoundError('Hasil decompile tidak ditemukan')
    return out


def resolve(decompile_id, rel):
    """Absolute path for ``rel`` inside the output tree; refuses anything that escapes it."""
    out = os.path.realpath(_out_dir(decompile_id))
    rel = (rel or '').strip('/')
    path = os.path.realpath(os.path.join(out, rel))
    if path != out and not path.startswith(out + os.sep):
        raise ValueError('Path tidak valid')
    return path


# ── decompiling ──
def _count_files(root):
    total = 0
    for _dirpath, _dirs, files in os.walk(root):
        total += len(files)
    return total


def _manifest_summary(out):
    path = os.path.join(out, 'resources', 'AndroidManifest.xml')
    if not os.path.isfile(path):
        return {}
    with open(path, encoding='utf-8', errors='replace') as fh:
        text = fh.read(MAX_VIEW_BYTES)
    attr = lambda name: (re.search(rf'\b{name}="([^"]*)"', text) or [None, None])[1]  # noqa: E731
    return {'package': attr('package'), 'version_name': attr(r'android:versionName'),
            'min_sdk': attr(r'android:minSdkVersion'), 'target_sdk': attr(r'android:targetSdkVersion'),
            'permissions': len(re.findall(r'<uses-permission\b', text)),
            'activities': len(re.findall(r'<activity\b', text)), 'services': len(re.findall(r'<service\b', text)),
            'receivers': len(re.findall(r'<receiver\b', text)), 'providers': len(re.findall(r'<provider\b', text))}


def _top_packages(sources, limit=12):
    """Largest Java package roots (two levels deep), to give the tree a starting point."""
    counts = {}
    for dirpath, _dirs, files in os.walk(sources):
        java = sum(1 for f in files if f.endswith('.java'))
        if not java:
            continue
        parts = os.path.relpath(dirpath, sources).split(os.sep)[:2]
        key = '.'.join(p for p in parts if p != '.')
        counts[key] = counts.get(key, 0) + java
    return sorted(counts.items(), key=lambda kv: -kv[1])[:limit]


def decompile(decompile_id, filename, deobf=False, timeout=None):
    java, jar = apk_convert.java_path(), jadx_jar()
    if not (java and jar):
        raise RuntimeError('jadx/Java belum terpasang (jalankan scripts/install_jadx.sh)')
    directory = _decompile_dir(decompile_id)
    sample = os.path.join(directory, 'in', secure_filename(filename))
    out = os.path.join(directory, 'out')
    timeout = timeout or int(os.environ.get('MOTOKU_APK_DECOMPILE_TIMEOUT', '900'))
    threads = str(max(1, min(int(os.environ.get('MOTOKU_JADX_THREADS', '4')), 16)))
    cmd = _jadx_cmd(java, jar) + ['-d', out, '--log-level', 'error', '--show-bad-code', '-j', threads]
    if deobf:
        cmd.append('--deobf')
    cmd.append(sample)
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'jadx melewati batas waktu {timeout} detik') from None
    finally:
        if os.path.exists(sample):
            os.remove(sample)
    output = (proc.stdout + '\n' + proc.stderr).strip()
    sources, resources = os.path.join(out, 'sources'), os.path.join(out, 'resources')
    source_files = _count_files(sources) if os.path.isdir(sources) else 0
    resource_files = _count_files(resources) if os.path.isdir(resources) else 0
    if not (source_files or resource_files):
        detail = next((line.strip() for line in reversed(output.splitlines()) if line.strip()), '')
        raise RuntimeError(f'jadx gagal (exit {proc.returncode}): {detail[:300]}')
    match = re.search(r'finished with errors, count: (\d+)', output)
    return {'decompile_id': decompile_id, 'file_name': filename, 'deobf': bool(deobf),
            'seconds': round(time.time() - started, 1), 'source_files': source_files,
            'resource_files': resource_files, 'errors': int(match.group(1)) if match else 0,
            'manifest': _manifest_summary(out), 'packages': _top_packages(sources) if source_files else [],
            'log': [line for line in output.splitlines() if line.startswith('ERROR')][-30:]}


# ── browsing ──
def list_dir(decompile_id, rel=''):
    path = resolve(decompile_id, rel)
    if not os.path.isdir(path):
        raise FileNotFoundError('Folder tidak ditemukan')
    out = os.path.realpath(_out_dir(decompile_id))
    entries = []
    with os.scandir(path) as it:
        for entry in it:
            if entry.is_symlink():
                continue
            is_dir = entry.is_dir()
            entries.append({'name': entry.name, 'path': os.path.relpath(entry.path, out).replace(os.sep, '/'),
                            'dir': is_dir, 'size': None if is_dir else entry.stat().st_size})
    entries.sort(key=lambda e: (not e['dir'], e['name'].lower()))
    return {'path': os.path.relpath(path, out).replace(os.sep, '/').lstrip('.'),
            'entries': entries[:MAX_LIST], 'truncated': len(entries) > MAX_LIST}


def _is_binary(chunk):
    return b'\0' in chunk[:8192]


def read_file(decompile_id, rel):
    path = resolve(decompile_id, rel)
    if not os.path.isfile(path):
        raise FileNotFoundError('File tidak ditemukan')
    size = os.path.getsize(path)
    with open(path, 'rb') as fh:
        data = fh.read(MAX_VIEW_BYTES)
    ext = os.path.splitext(path)[1]
    result = {'path': rel.strip('/'), 'size': size, 'truncated': size > MAX_VIEW_BYTES,
              'language': LANGUAGES.get(ext, LANGUAGES.get(ext.lower(), 'plaintext'))}
    if _is_binary(data):
        result.update(binary=True, content=None)
    else:
        result.update(binary=False, content=data.decode('utf-8', 'replace'))
    return result


def search(decompile_id, query, scope=''):
    """Case-insensitive plain-text search over text files. Stops at SEARCH_LIMIT hits or SEARCH_SECONDS."""
    query = (query or '').strip()
    if len(query) < 3:
        raise ValueError('Kata kunci minimal 3 karakter')
    if len(query) > 200:
        raise ValueError('Kata kunci terlalu panjang')
    root = resolve(decompile_id, scope)
    out = os.path.realpath(_out_dir(decompile_id))
    needle = query.lower()
    hits, scanned, deadline, partial = [], 0, time.time() + SEARCH_SECONDS, False
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            if time.time() > deadline or len(hits) >= SEARCH_LIMIT:
                partial = True
                break
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or os.path.getsize(path) > MAX_VIEW_BYTES:
                continue
            with open(path, 'rb') as fh:
                data = fh.read()
            if _is_binary(data) or needle.encode() not in data.lower():
                continue
            scanned += 1
            rel = os.path.relpath(path, out).replace(os.sep, '/')
            for number, line in enumerate(data.decode('utf-8', 'replace').splitlines(), 1):
                if needle in line.lower():
                    hits.append({'path': rel, 'line': number, 'text': line.strip()[:240]})
                    if len(hits) >= SEARCH_LIMIT:
                        break
        if partial:
            break
    return {'query': query, 'hits': hits, 'files': scanned, 'partial': partial}


def export_zip(decompile_id):
    """Zip the whole output once (cached next to it) for download."""
    out = _out_dir(decompile_id)
    target = os.path.join(_decompile_dir(decompile_id), 'export.zip')
    with _export_lock:
        if not os.path.isfile(target):
            tmp = target + '.tmp'
            with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                for dirpath, _dirs, files in os.walk(out):
                    for name in files:
                        path = os.path.join(dirpath, name)
                        if not os.path.islink(path):
                            zf.write(path, os.path.relpath(path, out))
            os.replace(tmp, target)
    return target
