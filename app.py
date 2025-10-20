import json
import os
import shutil
import tempfile
import zipfile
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

RULES_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)

# Seed a default ruleset if not present
if not RULES_FILE.exists():
    RULES_FILE.write_text(
        '''rules:
  - id: python-avoid-eval
    message: "Avoid using eval(); it can lead to code injection vulnerabilities."
    severity: ERROR
    languages: [python]
    pattern: eval($X)

  - id: insecure-os-system
    message: "Potential command injection via os.system with untrusted input."
    severity: WARNING
    languages: [python]
    pattern: os.system($X)

  - id: dangerous-subprocess-shell
    message: "Avoid subprocess with shell=True; prefer list args without shell."
    severity: WARNING
    languages: [python]
    patterns:
      - pattern: subprocess.run($ARGS, shell=True, ...)
''',
        encoding='utf-8'
    )

def _extract_zip_to_temp(file_storage) -> Path:
    """Extract an uploaded .zip to a temp directory and return its path."""
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_", dir=str(UPLOADS_DIR)))
    with zipfile.ZipFile(file_storage.stream) as zf:
        zf.extractall(tmpdir)
    return tmpdir

def _save_files_to_temp(file_storages) -> Path:
    """Save uploaded individual files to a temp directory and return its path."""
    tmpdir = Path(tempfile.mkdtemp(prefix="scan_", dir=str(UPLOADS_DIR)))
    for fs in file_storages:
        if not fs or not fs.filename:
            continue
        safe_name = Path(fs.filename).name  # strip any client path
        dest = tmpdir / safe_name
        fs.save(dest)
    return tmpdir

def _run_semgrep(target_path: Path, rules_path: Path) -> dict:
    """Execute semgrep and return parsed JSON results."""
    cmd = [
        'semgrep',
        '--config', str(rules_path),
        '--json',
        str(target_path)
    ]
    proc = run(cmd, stdout=PIPE, stderr=PIPE, text=True)
    if proc.returncode not in (0, 1):  # 0=no findings, 1=findings
        raise RuntimeError(f"Semgrep failed: {proc.stderr.strip()}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("Failed to parse Semgrep JSON output.")
    return data

@app.route('/')
def index():
    rules_yaml = RULES_FILE.read_text(encoding='utf-8') if RULES_FILE.exists() else ''
    return render_template('index.html', rules_yaml=rules_yaml)

@app.route('/update_rules', methods=['POST'])
def update_rules():
    rules_yaml = request.form.get('rules_yaml', '')
    RULES_FILE.write_text(rules_yaml, encoding='utf-8')
    flash('Rules updated successfully.', 'success')
    return redirect(url_for('index'))

@app.route('/scan', methods=['POST'])
def scan():
    # Accept either multiple individual files OR a single .zip
    files = request.files.getlist('code_files')  # may be empty
    zip_fs = request.files.get('code_zip')       # may be None

    have_files = any(f and f.filename for f in files)
    have_zip = bool(zip_fs and zip_fs.filename)

    if not have_files and not have_zip:
        flash('Please upload one or more source files, or a .zip of your project.', 'warning')
        return redirect(url_for('index'))

    try:
        if have_files:
            target_dir = _save_files_to_temp(files)
        else:
            target_dir = _extract_zip_to_temp(zip_fs)

        results = _run_semgrep(target_dir, RULES_FILE)

    except Exception as e:
        if 'target_dir' in locals() and isinstance(target_dir, Path) and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        flash(f'Scan failed: {e}', 'danger')
        return redirect(url_for('index'))

    findings = results.get('results', [])
    summary = {
        'num_findings': len(findings),
        'errors': results.get('errors', []),
        'paths_scanned': results.get('paths', {}).get('scanned', [])
    }
    return render_template('results.html', findings=findings, summary=summary)

# --- Minimal JSON API (optional) ---
@app.route('/api/health', methods=['GET'])
def api_health():
    return jsonify({"status": "ok"})

@app.route('/api/scan', methods=['POST'])
def api_scan():
    if 'code_zip' not in request.files:
        return jsonify({"error": "code_zip is required for API"}), 400
    code_zip = request.files['code_zip']
    try:
        target_dir = _extract_zip_to_temp(code_zip)
        results = _run_semgrep(target_dir, RULES_FILE)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify(results)

if __name__ == '__main__':
    # Dev server only; use gunicorn/uwsgi in production
    app.run(debug=True)

