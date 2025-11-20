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
DB_FILE = BASE_DIR / 'scans.db'  # <--- New Database File

RULES_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)

# --- Database Helper Functions ---
def get_db():
    """Connect to the SQLite database."""
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row # Allow accessing columns by name
    return conn

def init_db():
    """Create the table if it doesn't exist."""
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source TEXT,
                finding_count INTEGER,
                raw_results JSON
            )
        ''')

# Initialize DB on startup
init_db()

# Seed a default ruleset if not present (Same as before)
if not RULES_FILE.exists():
    RULES_FILE.write_text(
        '''rules:
  - id: python-avoid-eval
    message: "Avoid using eval(); it can lead to code injection vulnerabilities."
    severity: ERROR
    languages: [python]
    pattern: eval($X)
''', encoding='utf-8')

# --- Core Logic ---

def _extract_zip_to_temp(file_storage) -> Path:
    # NEW: uses system %TEMP% folder (invisible to Flask watcher)
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_"))
    with zipfile.ZipFile(file_storage.stream) as zf:
        zf.extractall(tmpdir)
    return tmpdir

def _save_files_to_temp(file_storages) -> Path:
    # NEW
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_")) 
    for fs in file_storages:
        # ... rest of code (keep the loop exactly the same)
        if not fs or not fs.filename:
            continue
        safe_name = Path(fs.filename).name
        dest = tmpdir / safe_name
        fs.save(dest)
    return tmpdir



def _run_semgrep(target_path: Path, rules_path: Path) -> dict:
    # 1. Find the absolute path to the semgrep executable
    # On Windows, this finds 'semgrep.exe' or 'semgrep.cmd' automatically
    semgrep_path = shutil.which("semgrep")
    
    if not semgrep_path:
        raise RuntimeError("Semgrep executable not found. Is it installed? (pip install semgrep)")

    # 2. Use the full path in the command
    cmd = [
        semgrep_path,
        '--config', str(rules_path),
        '--json',
        str(target_path)
    ]

    # 3. Run the command
    proc = run(cmd, stdout=PIPE, stderr=PIPE, text=True)
    
    if proc.returncode not in (0, 1): 
        raise RuntimeError(f"Semgrep failed: {proc.stderr.strip()}")
    
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("Failed to parse Semgrep JSON output.")

def save_scan_to_db(source, results):
    """Helper to insert scan data into SQLite."""
    findings = results.get('results', [])
    with get_db() as conn:
        conn.execute(
            'INSERT INTO scan_history (source, finding_count, raw_results) VALUES (?, ?, ?)',
            (source, len(findings), json.dumps(results))
        )

# --- Routes ---

@app.route('/')
def index():
    rules_yaml = RULES_FILE.read_text(encoding='utf-8') if RULES_FILE.exists() else ''
    
    # Fetch history to display on the dashboard
    with get_db() as conn:
        scans = conn.execute('SELECT * FROM scan_history ORDER BY timestamp DESC LIMIT 10').fetchall()
        
    return render_template('index.html', rules_yaml=rules_yaml, history=scans)

@app.route('/update_rules', methods=['POST'])
def update_rules():
    rules_yaml = request.form.get('rules_yaml', '')
    RULES_FILE.write_text(rules_yaml, encoding='utf-8')
    flash('Rules updated successfully.', 'success')
    return redirect(url_for('index'))

@app.route('/scan', methods=['POST'])
def scan():
    # Web Interface Scan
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

    # Redirect to the view_scan route instead of rendering directly
    # We get the ID of the scan we just inserted (using max ID as a shortcut)
    with get_db() as conn:
        last_id = conn.execute('SELECT MAX(id) FROM scan_history').fetchone()[0]
        
    return redirect(url_for('view_scan', scan_id=last_id))

@app.route('/scan/<int:scan_id>')
def view_scan(scan_id):
    """New route to view any past scan."""
    with get_db() as conn:
        row = conn.execute('SELECT * FROM scan_history WHERE id = ?', (scan_id,)).fetchone()
    
    if not row:
        return "Scan not found", 404
        
    full_data = json.loads(row['raw_results'])
    findings = full_data.get('results', [])
    summary = {
        'num_findings': row['finding_count'],
        'timestamp': row['timestamp'],
        'source': row['source'],
        'errors': full_data.get('errors', []),
        'paths_scanned': full_data.get('paths', {}).get('scanned', [])
    }
    return render_template('results.html', findings=findings, summary=summary)

# --- NEW: The API Endpoint for GitHub Actions ---
@app.route('/api/ingest', methods=['POST'])
def api_ingest():
    """Accepts JSON results from CI/CD pipelines."""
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