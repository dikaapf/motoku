from flask import Blueprint, abort, redirect, render_template, request, send_file, url_for

import db
from services import jobs
from tools import apk_tool

bp = Blueprint('apk', __name__)

# The HTML report embeds strings taken from the sample: render it in an opaque,
# script-only sandbox so it can never reach Motoku's origin or cookies.
REPORT_CSP = ("sandbox allow-scripts allow-popups; default-src 'none'; img-src data:; "
              "style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:")


def _render(job=None, data=None, error=None, status=200):
    return render_template('apk.html', job=job, data=data, error=error,
                           engine=apk_tool.engine_status(), recent=db.list_jobs('apk', limit=8),
                           max_mb=apk_tool.max_upload_bytes() // 1048576), status


@bp.route('/apk', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        upload = request.files.get('apk')
        if not upload or not upload.filename:
            return _render(error='Pilih file APK yang akan dianalisa', status=400)
        if not apk_tool.engine_status()['available']:
            return _render(error='Engine FlatScan belum terpasang di server', status=503)
        try:
            report_id, filename = apk_tool.save_upload(upload)
        except ValueError as e:
            return _render(error=str(e), status=400)
        job_id = jobs.enqueue('apk', filename, {'report_id': report_id, 'filename': filename})
        return redirect(url_for('apk.index', job=job_id))

    job = data = error = None
    job_id = request.args.get('job', '').strip()
    if job_id:
        job = jobs.get(job_id)
        if job is None or job['kind'] != 'apk':
            abort(404)
        if job['status'] == 'finished':
            data = job.get('result')
        elif job['status'] == 'failed':
            error = job['error']
    return _render(job, data, error)


@bp.route('/apk/report/<report_id>.<kind>')
def report(report_id, kind):
    try:
        path = apk_tool.report_file(report_id, kind)
    except ValueError:
        abort(404)
    if not path:
        abort(404)
    if kind == 'html':
        response = send_file(path, mimetype='text/html')
        response.headers['Content-Security-Policy'] = REPORT_CSP
        return response
    return send_file(path, mimetype='application/pdf', as_attachment=True,
                     download_name=f'flatscan-{report_id[:8]}.pdf')
