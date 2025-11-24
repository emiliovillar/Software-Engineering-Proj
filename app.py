import json
import os
import shutil
import tempfile
import zipfile
import sqlite3
import datetime
from pathlib import Path
from subprocess import run, PIPE

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify

# --- Flask setup ---
app = Flask(__name__)
app.config['SECRET_KEY'] = 'dev-change-me'  # replace in production

BASE_DIR = Path(__file__).resolve().parent
RULES_DIR = BASE_DIR / 'rules'
UPLOADS_DIR = BASE_DIR / 'uploads'
RULES_FILE = RULES_DIR / 'custom.yml'
DB_FILE = BASE_DIR / 'scans.db'  # <--- Database File

RULES_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)


# --- Database Helper Functions ---
def get_db():
    """Connect to the SQLite database."""
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row  # Allow accessing columns by name
    return conn


def init_db():
    """Create the table if it doesn't exist."""
    with get_db() as conn:
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source TEXT,
                finding_count INTEGER,
                raw_results JSON
            )
            '''
        )


# Initialize DB on startup
init_db()

# Seed a default ruleset if not present
if not RULES_FILE.exists():
    RULES_FILE.write_text(
        '''rules:
  - id: python-avoid-eval
    message: "Avoid using eval(); it can lead to code injection vulnerabilities."
    severity: ERROR
    languages: [python]
    pattern: eval($X)
''',
        encoding='utf-8',
    )


# --- Core Logic ---


def _extract_zip_to_temp(file_storage) -> Path:
    """Extract an uploaded zip file to a temp directory."""
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_"))
    with zipfile.ZipFile(file_storage.stream) as zf:
        zf.extractall(tmpdir)
    return tmpdir


def _save_files_to_temp(file_storages) -> Path:
    """Save uploaded files to a temp directory."""
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_"))
    for fs in file_storages:
        if not fs or not fs.filename:
            continue
        safe_name = Path(fs.filename).name  # strip dirs
        dest = tmpdir / safe_name
        fs.save(dest)
    return tmpdir


def _run_semgrep(target_path: Path, rules_path: Path) -> dict:
    """Run Semgrep on the given path with the given rules file."""
    semgrep_path = shutil.which("semgrep")
    if not semgrep_path:
        raise RuntimeError("Semgrep executable not found. Is it installed? (pip install semgrep)")

    cmd = [
        semgrep_path,
        '--config',
        str(rules_path),
        '--json',
        str(target_path),
    ]

    proc = run(cmd, stdout=PIPE, stderr=PIPE, text=True)

    # Semgrep returns 0 (no findings) or 1 (findings). Other codes = error.
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed: {proc.stderr.strip()}")

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("Failed to parse Semgrep JSON output.")


def save_scan_to_db(source, results):
    """Insert scan data into SQLite."""
    findings = results.get('results', [])
    with get_db() as conn:
        conn.execute(
            'INSERT INTO scan_history (source, finding_count, raw_results) VALUES (?, ?, ?)',
            (source, len(findings), json.dumps(results)),
        )


# --- Routes ---


@app.route('/')
def index():
    """Dashboard: rules editor, upload form, recent scans."""
    rules_yaml = RULES_FILE.read_text(encoding='utf-8') if RULES_FILE.exists() else ''

    # Fetch history to display on the dashboard
    with get_db() as conn:
        scans = (
            conn.execute(
                'SELECT * FROM scan_history ORDER BY timestamp DESC LIMIT 10'
            ).fetchall()
        )

    return render_template('index.html', rules_yaml=rules_yaml, history=scans)


@app.route('/update_rules', methods=['POST'])
def update_rules():
    """Update the custom Semgrep rules file from the textarea."""
    rules_yaml = request.form.get('rules_yaml', '')
    RULES_FILE.write_text(rules_yaml, encoding='utf-8')
    flash('Rules updated successfully.', 'success')
    return redirect(url_for('index'))


@app.route('/scan', methods=['POST'])
def scan():
    """Handle web-based scans (file uploads or zip)."""
    files = request.files.getlist('code_files')
    zip_fs = request.files.get('code_zip')

    have_files = any(f and f.filename for f in files)
    have_zip = bool(zip_fs and zip_fs.filename)

    if not have_files and not have_zip:
        flash('Please upload source files.', 'warning')
        return redirect(url_for('index'))

    try:
        target_dir = _save_files_to_temp(files) if have_files else _extract_zip_to_temp(zip_fs)
        results = _run_semgrep(target_dir, RULES_FILE)

        # Save Web Scan to DB
        save_scan_to_db('Web Upload', results)

    except Exception as e:
        if 'target_dir' in locals() and isinstance(target_dir, Path) and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        flash(f'Scan failed: {e}', 'danger')
        return redirect(url_for('index'))

    # Get ID of most recent scan
    with get_db() as conn:
        last_id = conn.execute('SELECT MAX(id) FROM scan_history').fetchone()[0]

    return redirect(url_for('view_scan', scan_id=last_id))


@app.route('/scan/<int:scan_id>')
def view_scan(scan_id):
    """View a specific past scan and enrich findings with full source lines."""
    with get_db() as conn:
        row = conn.execute(
            'SELECT * FROM scan_history WHERE id = ?',
            (scan_id,),
        ).fetchone()

    if not row:
        return "Scan not found", 404

    # Safely parse stored JSON
    try:
        full_data = json.loads(row['raw_results'])
    except json.JSONDecodeError:
        full_data = {}

    findings = full_data.get('results', [])
    summary = {
        'num_findings': row['finding_count'],
        'timestamp': row['timestamp'],
        'source': row['source'],
        'errors': full_data.get('errors', []),
        'paths_scanned': full_data.get('paths', {}).get('scanned', []),
    }

    # Enrich findings with full source line for nicer snippets
    for f in findings:
        extra = f.get('extra') or {}
        full_line = None

        try:
            path_str = f.get('path')
            start = f.get('start') or {}
            line_no = start.get('line')

            if path_str and isinstance(line_no, int):
                path = Path(path_str)
                if path.exists():
                    with path.open(encoding="utf-8", errors="ignore") as fh:
                        lines = fh.readlines()
                    if 1 <= line_no <= len(lines):
                        full_line = lines[line_no - 1].rstrip("\n")
        except Exception:
            # If anything goes wrong, we just skip enrichment for this finding.
            pass

        if full_line:
            extra['full_line'] = full_line
            f['extra'] = extra

    return render_template('results.html', findings=findings, summary=summary)


@app.route('/api/ingest', methods=['POST'])
def api_ingest():
    """Accept JSON results from CI/CD pipelines and store them."""
    try:
        results = request.get_json(force=True)
        if not results:
            return jsonify({'error': 'No JSON data provided'}), 400

        save_scan_to_db('GitHub Action', results)
        return jsonify({'status': 'success', 'message': 'Scan saved'}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(debug=True)
