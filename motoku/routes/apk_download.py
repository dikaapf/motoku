from flask import Blueprint, abort, redirect, render_template, request, send_file, url_for

import db
from services import jobs
from tools import apk_convert, apk_decompile, apk_download, apk_tool

bp = Blueprint('apk_download', __name__)


def _render(job=None, data=None, error=None, status=200):
    return render_template('apk_download.html', job=job, data=data, error=error,
                           engine=apk_download.engine_status(), scanner=apk_tool.engine_status(),
                           converter=apk_convert.engine_status(), decompiler=apk_decompile.engine_status(),
                           sources=apk_download.SOURCES, recent=db.list_jobs('apk_download', limit=8),
                           max_mb=apk_tool.max_upload_bytes() // 1048576), status


@bp.route('/apk-downloader', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        try:
            target = apk_download.parse_target(request.form.get('target'), request.form.get('source', 'auto'))
        except ValueError as e:
            return _render(error=str(e), status=400)
        if not apk_download.source_available(target['source']):
            reason = ('kredensial Google Play belum diset' if target['source'] == 'google-play'
                      else 'binary apkeep belum terpasang')
            return _render(error=f'Sumber {apk_download.SOURCES[target["source"]]} tidak tersedia: {reason}',
                           status=503)
        download_id = apk_download.new_download_id()
        job_id = jobs.enqueue('apk_download', apk_download.label(target),
                              {'download_id': download_id, 'target': target})
        return redirect(url_for('apk_download.index', job=job_id))

    job = data = error = None
    job_id = request.args.get('job', '').strip()
    if job_id:
        job = jobs.get(job_id)
        if job is None or job['kind'] != 'apk_download':
            abort(404)
        if job['status'] == 'finished':
            data = job.get('result')
        elif job['status'] == 'failed':
            error = job['error']
    return _render(job, data, error)


def _file_or_404(download_id, name):
    try:
        path = apk_download.file_path(download_id, name)
    except ValueError:
        abort(404)
    if not path:
        abort(404)
    return path


@bp.route('/apk-downloader/<download_id>/file/<path:name>')
def file(download_id, name):
    path = _file_or_404(download_id, name)
    return send_file(path, mimetype='application/vnd.android.package-archive', as_attachment=True,
                     download_name=name.replace('/', '_'))


@bp.route('/apk-downloader/<download_id>/scan', methods=['POST'])
def scan(download_id):
    name = request.form.get('file', '')
    path = _file_or_404(download_id, name)
    if not apk_tool.engine_status()['available']:
        return _render(error='Engine FlatScan belum terpasang di server', status=503)
    try:
        report_id, filename = apk_tool.import_file(path, name.replace('/', '_'))
    except ValueError as e:
        return _render(error=str(e), status=400)
    job_id = jobs.enqueue('apk', filename, {'report_id': report_id, 'filename': filename})
    return redirect(url_for('apk.index', job=job_id))
