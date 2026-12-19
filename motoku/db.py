"""SQLite persistence layer.

Replaces the previous JSON-file storage for tracking records and CCTV cameras.
The module uses the standard-library ``sqlite3`` driver, which keeps the
deployment dependency-free while still providing transactions, WAL concurrency,
and a simple migration path from the legacy JSON files.
"""

import json
import math
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
DEFAULT_DB_PATH = os.path.join(DATA_DIR, 'motoku.db')
LEGACY_TRACKING_FILE = os.path.join(DATA_DIR, 'tracking.json')
LEGACY_CAMERAS_FILE = os.path.join(DATA_DIR, 'cctv_indonesia.json')

SCHEMA = """
CREATE TABLE IF NOT EXISTS tracking (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    location_json TEXT,
    device_info_json TEXT
);

CREATE TABLE IF NOT EXISTS track_points (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tracking_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    lat REAL NOT NULL,
    lng REAL NOT NULL,
    accuracy REAL,
    timestamp TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    device_info_json TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tracking_id, seq),
    FOREIGN KEY (tracking_id) REFERENCES tracking(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS track_points_track_idx ON track_points (tracking_id, seq);

CREATE TABLE IF NOT EXISTS cameras (
    id TEXT PRIMARY KEY,
    name TEXT,
    city TEXT,
    district TEXT,
    province TEXT,
    lat REAL,
    lng REAL,
    source TEXT,
    source_url TEXT,
    type TEXT,
    url TEXT,
    status TEXT,
    kode_kabupaten TEXT
);
CREATE INDEX IF NOT EXISTS idx_cameras_city ON cameras(city);
CREATE INDEX IF NOT EXISTS idx_cameras_province ON cameras(province);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT,
    params_json TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    message TEXT,
    log_json TEXT,
    partial_json TEXT,
    result_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_kind_created ON jobs(kind, created_at);

-- ── S5: case management ──
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    tags_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT,
    data_json TEXT,
    sources_json TEXT,
    tags_json TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (case_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_id, type);
CREATE TABLE IF NOT EXISTS relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    src_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    source TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (case_id, src_id, dst_id, kind)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    entity_id INTEGER REFERENCES entities(id) ON DELETE SET NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    source TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    fingerprint TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (case_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    entity_id INTEGER REFERENCES entities(id) ON DELETE SET NULL,
    body TEXT NOT NULL,
    author TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime TEXT,
    note TEXT,
    author TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    data_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_case ON events(case_id, ts);
CREATE TABLE IF NOT EXISTS custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    object_type TEXT,
    object_id TEXT,
    digest TEXT,
    prev_hash TEXT,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custody_case ON custody(case_id, id);
CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT REFERENCES cases(id) ON DELETE SET NULL,
    type TEXT NOT NULL,
    target TEXT NOT NULL,
    label TEXT,
    checks_json TEXT,
    notify_json TEXT,
    interval_min INTEGER NOT NULL DEFAULT 1440,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run TEXT,
    next_run TEXT,
    last_status TEXT,
    snapshot_json TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id INTEGER REFERENCES watchlist(id) ON DELETE CASCADE,
    case_id TEXT,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    data_json TEXT,
    delivery_json TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS leases (
    name TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    expires REAL NOT NULL
);

-- ── S6: indexes for hot queries ──
CREATE INDEX IF NOT EXISTS idx_findings_case_status ON findings(case_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_relations_case ON relations(case_id);
CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id);
CREATE INDEX IF NOT EXISTS idx_attachments_case ON attachments(case_id);
CREATE INDEX IF NOT EXISTS idx_cases_status_updated ON cases(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_watch_due ON watchlist(enabled, next_run);
CREATE INDEX IF NOT EXISTS idx_watch_case ON watchlist(case_id);
CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id, acknowledged);
CREATE INDEX IF NOT EXISTS idx_alerts_watch ON alerts(watch_id);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at);

CREATE TABLE IF NOT EXISTS provider_daily (
    provider TEXT NOT NULL,
    day TEXT NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    cache_hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day)
);

CREATE TABLE IF NOT EXISTS provider_usage (
    provider TEXT PRIMARY KEY,
    calls INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    cache_hits INTEGER NOT NULL DEFAULT 0,
    last_called_at TEXT
);
"""

CAMERA_FIELDS = [
    'id', 'name', 'city', 'district', 'province', 'lat', 'lng',
    'source', 'source_url', 'type', 'url', 'status', 'kode_kabupaten',
]

_db_path = None
_init_lock = threading.Lock()


def configure(path=None, migrate=True):
    """Point the module at a database file and initialise the schema."""
    global _db_path
    close_connections()
    _db_path = path or os.environ.get('MOTOKU_DB_PATH') or DEFAULT_DB_PATH
    parent = os.path.dirname(os.path.abspath(_db_path))
    os.makedirs(parent, exist_ok=True)

    with _init_lock:
        _init_schema()
        if migrate:
            _migrate_legacy_files()


def get_db_path():
    return _db_path or os.environ.get('MOTOKU_DB_PATH') or DEFAULT_DB_PATH


_local = threading.local()


def _open(path):
    conn = sqlite3.connect(path, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA synchronous=NORMAL')    # safe with WAL, far fewer fsyncs
    conn.execute('PRAGMA busy_timeout=15000')
    conn.execute('PRAGMA cache_size=-16000')     # ~16 MB page cache per connection
    conn.execute('PRAGMA temp_store=MEMORY')
    return conn


def get_connection():
    """Return this thread's pooled connection for the configured database.

    SQLite connections are cheap but not free (WAL pragma + schema parsing on
    every open). Each thread keeps one connection per database path and reuses
    it; :func:`close_connections` drops them (used when the path changes).
    """
    path = get_db_path()
    pool = getattr(_local, 'pool', None)
    if pool is None:
        pool = _local.pool = {}
    conn = pool.get(path)
    if conn is None:
        conn = pool[path] = _open(path)
    return conn


def close_connections():
    pool = getattr(_local, 'pool', None) or {}
    for conn in pool.values():
        try:
            conn.close()
        except sqlite3.Error:
            pass
    pool.clear()


@contextmanager
def connection():
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def _init_schema():
    with connection() as conn:
        conn.executescript(SCHEMA)
        _add_missing_columns(conn)
        _backfill_track_points()


# Columns added after the first release; applied idempotently on start-up.
_COLUMN_MIGRATIONS = [
    ('provider_usage', 'cache_hits', 'INTEGER NOT NULL DEFAULT 0'),
]


def _add_missing_columns(conn):
    for table, column, ddl in _COLUMN_MIGRATIONS:
        existing = {row[1] for row in conn.execute(f'PRAGMA table_info({table})')}
        if column not in existing:
            conn.execute(f'ALTER TABLE {table} ADD COLUMN {column} {ddl}')


def _now():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def _migrate_legacy_files():
    """Import legacy JSON data once, when the target tables are empty."""
    with connection() as conn:
        tracking_count = conn.execute('SELECT COUNT(*) FROM tracking').fetchone()[0]
        if tracking_count == 0 and os.path.exists(LEGACY_TRACKING_FILE):
            try:
                with open(LEGACY_TRACKING_FILE, encoding='utf-8') as handle:
                    legacy = json.load(handle)
            except (OSError, ValueError):
                legacy = {}
            for tracking_id, item in legacy.items():
                conn.execute(
                    'INSERT OR IGNORE INTO tracking'
                    ' (id, label, created_at, status, location_json, device_info_json)'
                    ' VALUES (?, ?, ?, ?, ?, ?)',
                    (
                        tracking_id,
                        item.get('label') or 'Tanpa Label',
                        item.get('created_at') or _now(),
                        item.get('status') or 'pending',
                        json.dumps(item['location']) if item.get('location') else None,
                        json.dumps(item['device_info']) if item.get('device_info') else None,
                    ),
                )

        camera_count = conn.execute('SELECT COUNT(*) FROM cameras').fetchone()[0]
        if camera_count == 0 and os.path.exists(LEGACY_CAMERAS_FILE):
            try:
                with open(LEGACY_CAMERAS_FILE, encoding='utf-8') as handle:
                    legacy = json.load(handle)
            except (OSError, ValueError):
                legacy = {}
            rows = [
                tuple(cam.get(field) for field in CAMERA_FIELDS)
                for cam in legacy.get('cameras', [])
                if cam.get('id')
            ]
            if rows:
                placeholders = ', '.join('?' for _ in CAMERA_FIELDS)
                conn.executemany(
                    f'INSERT OR IGNORE INTO cameras ({", ".join(CAMERA_FIELDS)})'
                    f' VALUES ({placeholders})',
                    rows,
                )


# ── Tracking ──

def _track_from_row(row):
    if row is None:
        return None
    return {
        'label': row['label'],
        'created_at': row['created_at'],
        'status': row['status'],
        'location': json.loads(row['location_json']) if row['location_json'] else None,
        'device_info': json.loads(row['device_info_json']) if row['device_info_json'] else None,
    }


def create_tracking(tracking_id, label, created_at=None):
    with connection() as conn:
        conn.execute(
            'INSERT INTO tracking (id, label, created_at, status) VALUES (?, ?, ?, ?)',
            (tracking_id, label, created_at or _now(), 'pending'),
        )
    return get_tracking(tracking_id)


def get_tracking(tracking_id):
    with connection() as conn:
        row = conn.execute('SELECT * FROM tracking WHERE id = ?', (tracking_id,)).fetchone()
    return _track_from_row(row)


def list_tracking():
    with connection() as conn:
        rows = conn.execute('SELECT * FROM tracking ORDER BY created_at DESC').fetchall()
    return [(row['id'], _track_from_row(row)) for row in rows]


def update_tracking_location(tracking_id, location, device_info=None):
    device_json = json.dumps(device_info) if device_info is not None else None
    with connection() as conn:
        cursor = conn.execute(
            'UPDATE tracking SET status = ?, location_json = ?, device_info_json = ?'
            ' WHERE id = ?',
            ('success', json.dumps(location), device_json, tracking_id),
        )
        return cursor.rowcount > 0


def _track_point(row):
    return {
        'seq': row['seq'],
        'lat': row['lat'],
        'lng': row['lng'],
        'accuracy': row['accuracy'],
        'timestamp': row['timestamp'],
        'created_at': row['created_at'],
        'ip': row['ip'],
        'user_agent': row['user_agent'],
    }


def _haversine_m(first, second):
    radius = 6371008.8
    phi1, phi2 = math.radians(first['lat']), math.radians(second['lat'])
    dphi = phi2 - phi1
    dlambda = math.radians(second['lng'] - first['lng'])
    h = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(h)))


def _parse_time(value):
    text = str(value or '')
    for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def add_track_point(tracking_id, location, device_info=None, ip=None, user_agent=None):
    """Simpan satu titik lokasi. Mengembalikan titik yang disimpan, atau None bila tidak valid.

    Titik yang identik dalam 5 detik diabaikan (retry/klik ganda), tapi titik
    yang berbeda tetap ditambahkan sehingga lintasan bisa diputar.
    """
    if not isinstance(location, dict):
        return None
    try:
        lat = float(location.get('lat'))
        lng = float(location.get('lng'))
    except (AttributeError, TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return None

    accuracy = location.get('accuracy')
    try:
        accuracy = float(accuracy) if accuracy is not None else None
    except (TypeError, ValueError):
        accuracy = None

    timestamp = location.get('timestamp') or _now()
    device_json = json.dumps(device_info) if device_info is not None else None

    now = datetime.now()
    with connection() as conn:
        last = conn.execute(
            'SELECT seq, lat, lng, created_at FROM track_points WHERE tracking_id = ? ORDER BY seq DESC LIMIT 1',
            (tracking_id,),
        ).fetchone()
        if last is not None:
            last_time = _parse_time(last['created_at'])
            gap = (now - last_time).total_seconds() if last_time else 0
            if gap <= 5 and round(last['lat'], 5) == round(lat, 5) and round(last['lng'], 5) == round(lng, 5):
                return None

        seq = conn.execute(
            'SELECT COALESCE(MAX(seq), 0) AS s FROM track_points WHERE tracking_id = ?', (tracking_id,)
        ).fetchone()['s'] + 1
        conn.execute(
            'INSERT INTO track_points (tracking_id, seq, lat, lng, accuracy, timestamp, ip, user_agent, device_info_json, created_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (tracking_id, seq, lat, lng, accuracy, timestamp, ip, user_agent, device_json,
             now.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]),
        )
        conn.execute(
            'UPDATE tracking SET status = ?, location_json = ?, device_info_json = ? WHERE id = ?',
            ('success', json.dumps(location), device_json, tracking_id),
        )
        return {'seq': seq, 'lat': lat, 'lng': lng}


def list_track_points(tracking_id, limit=5000):
    with connection() as conn:
        rows = conn.execute(
            'SELECT seq, lat, lng, accuracy, timestamp, created_at, ip, user_agent FROM track_points '
            'WHERE tracking_id = ? ORDER BY seq ASC LIMIT ?',
            (tracking_id, limit),
        ).fetchall()
    return [_track_point(row) for row in rows]


def tracking_summary(tracking_id, points=None):
    points = list_track_points(tracking_id) if points is None else points
    if not points:
        return {'point_count': 0, 'distance_m': 0.0, 'duration_s': 0, 'avg_speed_mps': 0.0,
                'first': None, 'last': None, 'bounds': None}

    distance = sum(_haversine_m(points[i - 1], points[i]) for i in range(1, len(points)))
    first_time = _parse_time(points[0].get('created_at')) or _parse_time(points[0]['timestamp'])
    last_time = _parse_time(points[-1].get('created_at')) or _parse_time(points[-1]['timestamp'])
    duration = (last_time - first_time).total_seconds() if first_time and last_time else 0
    lats = [point['lat'] for point in points]
    lngs = [point['lng'] for point in points]

    return {
        'point_count': len(points),
        'distance_m': round(distance, 1),
        'duration_s': round(max(0.0, duration), 3),
        'avg_speed_mps': round(distance / duration, 3) if duration > 0 else 0.0,
        'first': points[0],
        'last': points[-1],
        'bounds': {'min_lat': min(lats), 'max_lat': max(lats), 'min_lng': min(lngs), 'max_lng': max(lngs)},
    }


def list_tracking_counts():
    with connection() as conn:
        rows = conn.execute('SELECT tracking_id AS id, COUNT(*) AS n FROM track_points GROUP BY tracking_id').fetchall()
    return {row['id']: row['n'] for row in rows}


def _backfill_track_points():
    """Pindahkan titik lama yang masih disimpan di tracking.location_json."""
    with connection() as conn:
        rows = conn.execute('SELECT id, location_json FROM tracking WHERE location_json IS NOT NULL').fetchall()
        for row in rows:
            has_points = conn.execute('SELECT COUNT(*) AS c FROM track_points WHERE tracking_id = ?', (row['id'],)).fetchone()['c']
            if has_points:
                continue
            try:
                location = json.loads(row['location_json'])
            except (TypeError, ValueError):
                continue
            if isinstance(location, dict) and location.get('lat') is not None and location.get('lng') is not None:
                add_track_point(row['id'], location, None)


# ── Cameras ──

def _camera_from_row(row):
    return {field: row[field] for field in CAMERA_FIELDS}


def load_cameras():
    with connection() as conn:
        rows = conn.execute('SELECT * FROM cameras').fetchall()
    return [_camera_from_row(row) for row in rows]


def get_camera(camera_id):
    with connection() as conn:
        row = conn.execute('SELECT * FROM cameras WHERE id = ?', (camera_id,)).fetchone()
    return _camera_from_row(row) if row else None


def get_cities():
    with connection() as conn:
        rows = conn.execute(
            'SELECT city, COUNT(*) AS total FROM cameras GROUP BY city ORDER BY city'
        ).fetchall()
    return {row['city'] or 'Unknown': row['total'] for row in rows}


def save_camera(camera):
    values = tuple(camera.get(field) for field in CAMERA_FIELDS)
    placeholders = ', '.join('?' for _ in CAMERA_FIELDS)
    updates = ', '.join(f'{field} = excluded.{field}' for field in CAMERA_FIELDS if field != 'id')
    with connection() as conn:
        conn.execute(
            f'INSERT INTO cameras ({", ".join(CAMERA_FIELDS)}) VALUES ({placeholders})'
            f' ON CONFLICT(id) DO UPDATE SET {updates}',
            values,
        )
    return True


def replace_cameras(cameras):
    rows = [
        tuple(cam.get(field) for field in CAMERA_FIELDS)
        for cam in cameras
        if cam.get('id')
    ]
    placeholders = ', '.join('?' for _ in CAMERA_FIELDS)
    with connection() as conn:
        conn.execute('DELETE FROM cameras')
        if rows:
            conn.executemany(
                f'INSERT INTO cameras ({", ".join(CAMERA_FIELDS)}) VALUES ({placeholders})',
                rows,
            )
    return len(rows)


# ── Provider usage ──

def record_provider_call(provider, success=True):
    with connection() as conn:
        conn.execute(
            'INSERT INTO provider_usage (provider, calls, errors, last_called_at)'
            ' VALUES (?, 1, ?, ?)'
            ' ON CONFLICT(provider) DO UPDATE SET'
            ' calls = calls + 1,'
            ' errors = errors + excluded.errors,'
            ' last_called_at = excluded.last_called_at',
            (provider, 0 if success else 1, _now()),
        )


def record_provider_cache_hit(provider):
    with connection() as conn:
        conn.execute(
            'INSERT INTO provider_usage (provider, calls, errors, cache_hits, last_called_at)'
            ' VALUES (?, 0, 0, 1, NULL)'
            ' ON CONFLICT(provider) DO UPDATE SET cache_hits = cache_hits + 1',
            (provider,),
        )


@contextmanager
def provider_call(provider):
    """Record a provider call, including failures, without swallowing errors."""
    try:
        yield
    except Exception:
        record_provider_call(provider, success=False)
        raise
    else:
        record_provider_call(provider, success=True)


def record_provider_daily(provider, cached=False, success=True):
    day = datetime.now().strftime('%Y-%m-%d')
    calls, errors, hits = (0, 0, 1) if cached else (1, 0 if success else 1, 0)
    with connection() as conn:
        conn.execute(
            'INSERT INTO provider_daily (provider, day, calls, errors, cache_hits)'
            ' VALUES (?, ?, ?, ?, ?)'
            ' ON CONFLICT(provider, day) DO UPDATE SET'
            ' calls = calls + excluded.calls, errors = errors + excluded.errors,'
            ' cache_hits = cache_hits + excluded.cache_hits',
            (provider, day, calls, errors, hits),
        )


def provider_history(days=14):
    """Return ``{provider: {day: {calls, errors, cache_hits}}}`` for recent days."""
    from datetime import timedelta

    since = (datetime.now() - timedelta(days=days - 1)).strftime('%Y-%m-%d')
    with connection() as conn:
        rows = conn.execute(
            'SELECT provider, day, calls, errors, cache_hits FROM provider_daily'
            ' WHERE day >= ? ORDER BY day', (since,)).fetchall()
    out = {}
    for r in rows:
        out.setdefault(r['provider'], {})[r['day']] = {
            'calls': r['calls'], 'errors': r['errors'], 'cache_hits': r['cache_hits']}
    return out


def provider_usage():
    with connection() as conn:
        rows = conn.execute(
            'SELECT provider, calls, errors, cache_hits, last_called_at'
            ' FROM provider_usage ORDER BY calls DESC, provider ASC'
        ).fetchall()
    return [dict(row) for row in rows]


# ── Jobs ──
JOB_JSON_FIELDS = ('params', 'log', 'partial', 'result')


def _job_from_row(row):
    if row is None:
        return None
    job = dict(row)
    for field in JOB_JSON_FIELDS:
        raw = job.pop(f'{field}_json', None)
        job[field] = json.loads(raw) if raw else ([] if field == 'log' else None)
    return job


def create_job(job_id, kind, target, params):
    with connection() as conn:
        conn.execute(
            'INSERT INTO jobs (id, kind, target, params_json, status, progress, created_at)'
            " VALUES (?, ?, ?, ?, 'queued', 0, ?)",
            (job_id, kind, target, json.dumps(params or {}), _now()),
        )


def get_job(job_id):
    with connection() as conn:
        row = conn.execute('SELECT * FROM jobs WHERE id = ?', (job_id,)).fetchone()
    return _job_from_row(row)


def list_jobs(kind=None, limit=20):
    sql = ('SELECT id, kind, target, status, progress, message, error, created_at,'
           ' started_at, finished_at FROM jobs')
    args = []
    if kind:
        sql += ' WHERE kind = ?'
        args.append(kind)
    sql += ' ORDER BY created_at DESC, rowid DESC LIMIT ?'
    args.append(limit)
    with connection() as conn:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


def update_job(job_id, **fields):
    """Update job columns; JSON fields (log/partial/result/params) are encoded."""
    if not fields:
        return
    columns = []
    values = []
    for key, value in fields.items():
        if key in JOB_JSON_FIELDS:
            columns.append(f'{key}_json = ?')
            values.append(json.dumps(value, default=str))
        elif key in ('status', 'progress', 'message', 'error', 'started_at', 'finished_at'):
            columns.append(f'{key} = ?')
            values.append(value)
        else:
            raise ValueError(f'Unknown job field: {key}')
    values.append(job_id)
    with connection() as conn:
        conn.execute(f'UPDATE jobs SET {", ".join(columns)} WHERE id = ?', values)


def now():
    return _now()


def stats():
    with connection() as conn:
        tracking_total = conn.execute('SELECT COUNT(*) FROM tracking').fetchone()[0]
        camera_total = conn.execute('SELECT COUNT(*) FROM cameras').fetchone()[0]
        job_total = conn.execute('SELECT COUNT(*) FROM jobs').fetchone()[0]
    return {
        'job_total': job_total,
        'tracking_total': tracking_total,
        'camera_total': camera_total,
        'db_path': get_db_path(),
    }
