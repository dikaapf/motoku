from flask import Blueprint, abort, redirect, render_template, request, send_file, url_for

import db
from services import jobs
from tools import apk_convert, apk_decompile, apk_download, apk_tool

bp = Blueprint('apk_convert', __name__)


def _render(job=None, data=None, error=None, status=200):
    return render_template('apk_convert.html', job=job, data=data, error=error,
                           engine=apk_convert.engine_status(), scanner=apk_tool.engine_status(),
                           modes=apk_convert.MODES, decompiler=apk_decompile.engine_status(), recent=db.list_jobs('apk_convert', limit=8),
                           fingerprint=apk_convert.signing_fingerprint(),
                           max_mb=apk_tool.max_upload_bytes() // 1048576), status


def _enqueue(convert_id, filename, mode):
    job_id = jobs.enqueue('apk_convert', filename, {'convert_id': convert_id, 'filename': filename, 'mode': mode})
    return redirect(url_for('apk_convert.index', job=job_id))


def _mode_or_error(mode):
    if mode not in apk_convert.MODES:
        return 'Mode tidak dikenal', 400
    if mode == 'merge' and not apk_convert.engine_status()['merge']:
        return 'Mode merge tidak tersedia: Java/APKEditor belum terpasang di server', 503
    return None


@bp.route('/apk-converter', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        mode = request.form.get('mode', 'merge')
        problem = _mode_or_error(mode)
        if problem:
            return _render(error=problem[0], status=problem[1])
        upload = request.files.get('bundle')
        if not upload or not upload.filename:
            return _render(error='Pilih file XAPK/APKS/APKM terlebih dahulu', status=400)
        try:
            convert_id, filename = apk_convert.save_upload(upload)
        except ValueError as e:
            return _render(error=str(e), status=400)
        return _enqueue(convert_id, filename, mode)

    job = data = error = None
    job_id = request.args.get('job', '').strip()
    if job_id:
        job = jobs.get(job_id)
        if job is None or job['kind'] != 'apk_convert':
            abort(404)
        if job['status'] == 'finished':
            data = job.get('result')
        elif job['status'] == 'failed':
            error = job['error']
    return _render(job, data, error)


@bp.route('/apk-converter/from-download/<download_id>', methods=['POST'])
def from_download(download_id):
    """Hand a bundle fetched by the APK Downloader straight to the converter."""
    mode = request.form.get('mode', 'merge')
    problem = _mode_or_error(mode)
    if problem:
        return _render(error=problem[0], status=problem[1])
    name = request.form.get('file', '')
    try:
        path = apk_download.file_path(download_id, name)
    except ValueError:
        abort(404)
    if not path:
        abort(404)
    try:
        convert_id, filename = apk_convert.import_file(path, name.replace('/', '_'))
    except ValueError as e:
        return _render(error=str(e), status=400)
    return _enqueue(convert_id, filename, mode)


def _file_or_404(convert_id, name):
    try:
        path = apk_convert.file_path(convert_id, name)
    except ValueError:
        abort(404)
    if not path:
        abort(404)
    return path


@bp.route('/apk-converter/<convert_id>/file/<name>')
def file(convert_id, name):
    path = _file_or_404(convert_id, name)
    mimetype = ('application/vnd.android.package-archive' if name.lower().endswith('.apk')
                else 'application/octet-stream')
    return send_file(path, mimetype=mimetype, as_attachment=True, download_name=name)


@bp.route('/apk-converter/<convert_id>/scan', methods=['POST'])
def scan(convert_id):
    name = request.form.get('file', '')
    path = _file_or_404(convert_id, name)
    if not apk_tool.engine_status()['available']:
        return _render(error='Engine FlatScan belum terpasang di server', status=503)
    try:
        report_id, filename = apk_tool.import_file(path, name)
    except ValueError as e:
        return _render(error=str(e), status=400)
    job_id = jobs.enqueue('apk', filename, {'report_id': report_id, 'filename': filename})
    return redirect(url_for('apk.index', job=job_id))
