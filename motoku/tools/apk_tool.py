"""Android APK / DEX static analysis via FlatScan (github.com/dikaapf/FlatScan).

FlatScan is a standalone Go binary that never executes the sample. Motoku
saves the upload under ``data/apk/<report_id>/``, runs the binary in a
background job, keeps the JSON result in the job row plus the HTML/PDF reports
on disk, and deletes the sample itself as soon as the scan ends.
"""

import functools
import json
import os
import re
import shutil
import subprocess
import uuid

from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK_DIR = os.environ.get('MOTOKU_APK_DIR') or os.path.join(BASE_DIR, 'data', 'apk')

ALLOWED_EXT = ('.apk', '.dex')
REPORT_FILES = {'html': 'report.html', 'pdf': 'report.pdf'}
REPORT_ID_RE = re.compile(r'^[0-9a-f]{32}$')
# FlatScan exits 10 (suspicious) / 20 (malicious) for successful scans.
OK_EXIT_CODES = (0, 10, 20)
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
PERMISSION_RISK_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}


def binary_path():
    """FlatScan binary: $MOTOKU_FLATSCAN_PATH, then PATH, then motoku/bin/flatscan."""
    candidates = [os.environ.get('MOTOKU_FLATSCAN_PATH'), shutil.which('flatscan'),
                  os.path.join(BASE_DIR, 'bin', 'flatscan')]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def rules_path():
    """FlatScan's Android rule pack, if installed next to the binary."""
    candidates = [os.environ.get('MOTOKU_FLATSCAN_RULES'),
                  os.path.join(BASE_DIR, 'bin', 'flatscan-rules', 'android-risk.rule'),
                  '/usr/local/share/flatscan/android-risk.rule']
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


@functools.lru_cache(maxsize=4)
def _version(path):
    try:
        out = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip().replace('FlatScan', '').strip() or None


def engine_status():
    path = binary_path()
    return {'available': bool(path), 'version': _version(path) if path else None,
            'rules': bool(rules_path())}


def max_upload_bytes():
    return int(os.environ.get('MOTOKU_APK_MAX_MB', '200')) * 1024 * 1024


def _report_dir(report_id):
    if not REPORT_ID_RE.match(report_id or ''):
        raise ValueError('ID laporan tidak valid')
    return os.path.join(WORK_DIR, report_id)


def _check_sample(filename, head):
    filename = secure_filename(filename or '') or 'sample.apk'
    if not filename.lower().endswith(ALLOWED_EXT):
        raise ValueError('Hanya file .apk atau .dex yang didukung')
    if not (head.startswith(b'PK\x03\x04') or head.startswith(b'dex\n')):
        raise ValueError('File bukan APK (ZIP) atau DEX yang valid')
    return filename


def _new_report_dir():
    report_id = uuid.uuid4().hex
    directory = _report_dir(report_id)
    os.makedirs(directory, exist_ok=True)
    return report_id, directory


def save_upload(upload):
    """Validate and store an uploaded APK/DEX. Returns ``(report_id, filename)``."""
    head = upload.stream.read(4)
    upload.stream.seek(0)
    filename = _check_sample(upload.filename, head)
    report_id, directory = _new_report_dir()
    upload.save(os.path.join(directory, filename))
    return report_id, filename


def import_file(path, filename):
    """Copy an APK/DEX already on disk (e.g. from the APK Downloader) in for scanning."""
    with open(path, 'rb') as fh:
        head = fh.read(4)
    filename = _check_sample(filename, head)
    report_id, directory = _new_report_dir()
    shutil.copyfile(path, os.path.join(directory, filename))
    return report_id, filename


def report_file(report_id, kind):
    """Absolute path of a stored report, or None."""
    if kind not in REPORT_FILES:
        return None
    path = os.path.join(_report_dir(report_id), REPORT_FILES[kind])
    return path if os.path.isfile(path) else None


def scan(report_id, filename, timeout=None):
    """Run FlatScan on a stored upload. The sample is deleted afterwards."""
    directory = _report_dir(report_id)
    sample = os.path.join(directory, secure_filename(filename))
    try:
        binary = binary_path()
        if not binary:
            raise RuntimeError('Binary FlatScan tidak ditemukan (set MOTOKU_FLATSCAN_PATH)')
        if not os.path.isfile(sample):
            raise RuntimeError('File sampel tidak ditemukan')
        cmd = [binary, '-m', 'deep', '-f', sample, '--json', '-',
               '--html', os.path.join(directory, REPORT_FILES['html']),
               '--pdf', os.path.join(directory, REPORT_FILES['pdf']),
               '--no-splash', '--no-progress', '--no-color', '--quiet']
        rules = rules_path()
        if rules:
            cmd += ['--rules', rules]
        timeout = timeout or int(os.environ.get('MOTOKU_APK_TIMEOUT', '300'))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f'FlatScan melewati batas waktu {timeout} detik') from None
        if proc.returncode not in OK_EXIT_CODES:
            raise RuntimeError(f'FlatScan gagal (exit {proc.returncode}): {proc.stderr.strip()[-300:]}')
        try:
            raw = json.loads(proc.stdout)
        except ValueError:
            raise RuntimeError('Output FlatScan bukan JSON yang valid') from None
    finally:
        if os.path.exists(sample):
            os.remove(sample)
    return summarise(raw, report_id, filename)


def summarise(raw, report_id, filename):
    """Normalise FlatScan output for Motoku: hide server paths, add view helpers."""
    raw['target'] = filename
    raw['file_name'] = filename
    raw['report_id'] = report_id
    raw['reports'] = {kind: bool(report_file(report_id, kind)) for kind in REPORT_FILES}

    findings = sorted(raw.get('findings') or [],
                      key=lambda f: (SEVERITIES.index(f.get('severity')) if f.get('severity') in SEVERITIES else 9,
                                     -(f.get('score') or 0)))
    raw['findings'] = findings
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f.get('severity') in counts:
            counts[f['severity']] += 1
    raw['severity_counts'] = counts

    apk = raw.get('apk') or {}
    if apk.get('permissions'):
        apk['permissions'] = sorted(apk['permissions'],
                                    key=lambda p: (PERMISSION_RISK_ORDER.get(p.get('risk'), 9), p.get('name', '')))
    raw['level'] = verdict_level(raw.get('risk_score') or 0)
    return raw


def verdict_level(score):
    """Map FlatScan's 0–100 risk score onto Motoku's verdict vocabulary."""
    if score >= 80:
        return 'malicious'
    if score >= 30:
        return 'suspicious'
    return 'clean'
