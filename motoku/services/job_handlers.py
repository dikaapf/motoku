"""Job handler registrations. Imported by the app and by RQ workers."""

from services import jobs, recon
from tools import (
    apk_convert,
    apk_decompile,
    apk_download,
    apk_tool,
    cloud_tool,
    portscan_tool,
    subdomain_tool,
    takeover_tool,
    typosquat,
    wmn_tool,
)


@jobs.handler('recon', 'Recon domain lengkap')
def recon_job(ctx, domain, options=None, case_id=None, actor=None):
    report = recon.run(ctx, domain, options)
    if case_id:
        from services import importer
        ctx.progress(99, f'Import hasil ke case {case_id}')
        report['case_import'] = importer.import_result(case_id, 'recon', report, actor or 'recon-job', label=domain)
    return report


@jobs.handler('subdomain', 'Subdomain enumeration')
def subdomain_job(ctx, domain, takeover=True):
    data = subdomain_tool.enumerate_subdomains(domain, progress=lambda p, m: ctx.progress(p * 0.9, m))
    data['takeover'] = None
    if takeover:
        ctx.progress(90, 'Cek subdomain takeover')
        data['takeover'] = takeover_tool.scan(data['hosts'])
    vulnerable = {f['host'] for f in (data['takeover'] or {}).get('findings', [])}
    data['graph'] = subdomain_tool.build_graph(data, vulnerable)
    return data


@jobs.handler('apk', 'APK scanner (FlatScan)')
def apk_job(ctx, report_id, filename):
    ctx.progress(10, f'Analisa statis {filename} dengan FlatScan')
    result = apk_tool.scan(report_id, filename)
    ctx.log(f'Skor risiko {result.get("risk_score")} — {result.get("verdict")}')
    return result


@jobs.handler('apk_decompile', 'APK decompiler (jadx)')
def apk_decompile_job(ctx, decompile_id, filename, deobf=False):
    ctx.progress(10, f'Decompile {filename} dengan jadx' + (' (deobfuscation)' if deobf else ''))
    result = apk_decompile.decompile(decompile_id, filename, deobf)
    ctx.log(f'{result["source_files"]} file sumber, {result["resource_files"]} resource, {result["errors"]} error')
    return result


@jobs.handler('apk_convert', 'APK converter')
def apk_convert_job(ctx, convert_id, filename, mode):
    ctx.progress(10, f'{apk_convert.MODES[mode]}: {filename}')
    result = apk_convert.convert(convert_id, filename, mode)
    ctx.log(f'{len(result["files"])} file dihasilkan')
    return result


@jobs.handler('apk_download', 'APK downloader')
def apk_download_job(ctx, download_id, target):
    ctx.progress(10, f'Unduh {apk_download.label(target)} dari {apk_download.SOURCES[target["source"]]}')
    result = apk_download.download(download_id, target)
    ctx.log(f'{len(result["files"])} file terunduh')
    return result


@jobs.handler('portscan', 'Port scan')
def portscan_job(ctx, target, ports='top', engine='auto'):
    ctx.progress(5, f'Scan {target} ({ports})')
    return portscan_tool.scan(target, ports, engine,
                              progress=lambda i, n: ctx.progress(5 + 90 * i / n))


@jobs.handler('username', 'Username WhatsMyName')
def username_job(ctx, username, categories=None, include_nsfw=False):
    ctx.progress(5, f'Cek @{username} di situs WhatsMyName')
    return wmn_tool.search(username, categories=categories or None, include_nsfw=include_nsfw,
                           progress=lambda p, m: ctx.progress(5 + p * 0.93, m))


@jobs.handler('typosquat', 'Typosquatting')
def typosquat_job(ctx, domain, max_candidates=1500):
    ctx.progress(2, f'Membuat permutasi {domain}')
    return typosquat.scan(domain, max_candidates=max_candidates,
                          progress=lambda p, m: ctx.progress(2 + p * 0.96, m))


@jobs.handler('cloud', 'Cloud storage & GitHub leak')
def cloud_job(ctx, keyword, providers=('s3', 'gcs', 'azure'), github=True):
    ctx.progress(2, f'Cari bucket untuk {keyword}')
    result = cloud_tool.find_buckets(keyword, providers=tuple(providers),
                                     progress=lambda p, m: ctx.progress(2 + p * 0.8, m))
    result['github'] = None
    if github and '.' in keyword:
        ctx.progress(85, 'GitHub code search')
        try:
            result['github'] = cloud_tool.github_leaks(keyword)
        except Exception as e:
            result['github'] = {'status': 'error', 'message': str(e), 'results': []}
    return result


@jobs.handler('watch', 'Watchlist check')
def watch_job(ctx, watch_id):
    from services import watch
    item = watch.get(watch_id)
    if item is None:
        raise ValueError('Watch item tidak ditemukan')
    return watch.run_watch(item, progress=lambda p, m: ctx.progress(p, m))
