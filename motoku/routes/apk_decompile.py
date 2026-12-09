import os

from flask import Blueprint, abort, jsonify, redirect, render_template, request, send_file, url_for

import db
from services import jobs
from tools import apk_convert, apk_decompile, apk_download, apk_tool

bp = Blueprint('apk_decompile', __name__)

# Where an "Decompile" button may hand a file over from: source -> file_path(id, name)
SOURCES = {'download': apk_download.file_path, 'convert': apk_convert.file_path}


def _render(job=None, data=None, error=None, status=200):
    return render_template('apk_decompile.html', job=job, data=data, error=error,
                           engine=apk_decompile.engine_status(), recent=db.list_jobs('apk_decompile', limit=8),
                           max_mb=apk_tool.max_upload_bytes() // 1048576), status


def _enqueue(decompile_id, filename, deobf):
    job_id = jobs.enqueue('apk_decompile', filename,
                          {'decompile_id': decompile_id, 'filename': filename, 'deobf': deobf})
    return redirect(url_for('apk_decompile.index', job=job_id))


def _unavailable():
    if not apk_decompile.engine_status()['available']:
        return _render(error='jadx/Java belum terpasang di server (scripts/install_jadx.sh)', status=503)
    return None


@bp.route('/apk-decompiler', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        problem = _unavailable()
        if problem:
            return problem
        upload = request.files.get('sample')
        if not upload or not upload.filename:
            return _render(error='Pilih file APK/DEX terlebih dahulu', status=400)
        try:
            decompile_id, filename = apk_decompile.save_upload(upload)
        except ValueError as e:
            return _render(error=str(e), status=400)
        return _enqueue(decompile_id, filename, request.form.get('deobf') == '1')

    job = data = error = None
    job_id = request.args.get('job', '').strip()
    if job_id:
        job = jobs.get(job_id)
        if job is None or job['kind'] != 'apk_decompile':
            abort(404)
        if job['status'] == 'finished':
            data = job.get('result')
        elif job['status'] == 'failed':
            error = job['error']
    return _render(job, data, error)


@bp.route('/apk-decompiler/import', methods=['POST'])
def import_from():
    """Decompile a file produced by the APK Downloader or APK Converter."""
    lookup = SOURCES.get(request.form.get('source', ''))
    if lookup is None:
        abort(400)
    problem = _unavailable()
    if problem:
        return problem
    name = request.form.get('file', '')
    try:
        path = lookup(request.form.get('id', ''), name)
    except ValueError:
        abort(404)
    if not path:
        abort(404)
    try:
        decompile_id, filename = apk_decompile.import_file(path, name.replace('/', '_'))
    except ValueError as e:
        return _render(error=str(e), status=400)
    return _enqueue(decompile_id, filename, request.form.get('deobf') == '1')


def _api(func, *args):
    try:
        return jsonify(func(*args))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except FileNotFoundError as e:
        return jsonify(error=str(e)), 404


@bp.route('/apk-decompiler/<decompile_id>/tree')
def tree(decompile_id):
    return _api(apk_decompile.list_dir, decompile_id, request.args.get('path', ''))


@bp.route('/apk-decompiler/<decompile_id>/file')
def file(decompile_id):
    return _api(apk_decompile.read_file, decompile_id, request.args.get('path', ''))


@bp.route('/apk-decompiler/<decompile_id>/search')
def search(decompile_id):
    return _api(apk_decompile.search, decompile_id, request.args.get('q', ''), request.args.get('scope', ''))


@bp.route('/apk-decompiler/<decompile_id>/raw')
def raw(decompile_id):
    try:
        path = apk_decompile.resolve(decompile_id, request.args.get('path', ''))
    except (ValueError, FileNotFoundError):
        abort(404)
    if not os.path.isfile(path):
        abort(404)
    resp = send_file(path, mimetype='application/octet-stream', as_attachment=True)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@bp.route('/apk-decompiler/<decompile_id>/export.zip')
def export(decompile_id):
    try:
        path = apk_decompile.export_zip(decompile_id)
    except (ValueError, FileNotFoundError):
        abort(404)
    return send_file(path, mimetype='application/zip', as_attachment=True,
                     download_name=f'jadx-{decompile_id[:8]}.zip')
