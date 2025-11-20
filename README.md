# 🛡️ DevSecOps Semgrep Dashboard

## 🚀 Project Overview

This project is a **full-cycle security analysis platform** that bridges the gap between local development and CI/CD pipelines. It uses **Semgrep** to perform static analysis on source code and aggregates findings into a centralized Flask dashboard.

It supports two distinct workflows:

1. **Manual Audit:** Users upload files or ZIPs via the web interface for ad-hoc scanning.
2. **CI/CD Integration:** A GitHub Action automatically scans code on every push and sends JSON results to the dashboard's API.

---

## ✨ Key Features

- **Hybrid Scanning:** Supports both "Drag & Drop" manual scans and automated "Push-based" scans from GitHub.
- **Centralized History:** Uses a **SQLite database** (`scans.db`) to persist scan records, timestamps, and finding counts.
- **Custom Rules Engine:** Edit and save Semgrep YAML rules directly from the UI (`rules/custom.yml`).
- **API Ingestion:** Dedicated endpoint (`POST /api/ingest`) for receiving security telemetry from external pipelines.
- **Smart Remediation:** Prevents auto-reload crashes by safely handling file uploads in system temporary directories.

---

## 🛠️ Installation & Setup

### 1. Prerequisites

- **Python 3.10+**
- **Semgrep CLI**
    ```bash
    pip install semgrep
    ```
- **Git**

### 2. Project Structure

```text
/
├── .github/
│   └── workflows/
│       └── semgrep.yml
├── rules/
│   └── custom.yml
├── templates/
│   ├── index.html
│   └── results.html
├── app.py
├── scans.db
└── requirements.txt
```

### 3. Running the Application

Install dependencies:
```bash
pip install flask
```

Start server:
```bash
python app.py
```

Access at:  
`http://127.0.0.1:5000/`

---

## 🤖 CI/CD Integration (GitHub Actions)

1. Code is pushed to GitHub  
2. GitHub Action triggers  
3. Semgrep scans repo  
4. Results are POSTed to the Flask dashboard  

### Local Testing Requirements

GitHub cannot reach localhost ⇒ use ngrok:

```bash
ngrok http 5000
```

Add the ngrok URL as a repo secret:

**`DASHBOARD_URL`**

---

## ✅ Project Tasks & To-Do List

### **Priority 1: UI & UX Improvements**
- [ ] **Clean Up UI:** Improve layout consistency, spacing, and color palette.
- [ ] **Convert to Bootstrap/Tailwind:** Replace raw HTML/CSS for a clean, responsive UI.
- [ ] **Fix Alignment Issues:** Ensure tables, buttons, and forms align properly across pages.
- [ ] **Improve Results Page Formatting:** Better grouping of rules, messages, and file paths.
- [ ] **Add Loading Indicators** for long-running scans.
- [ ] **Add Toast Notifications** for success, error, and validation messages.

### **Priority 2: Functional & Code Quality Upgrades**
- [ ] **Test Edge Cases:**  
  - Empty uploads  
  - Corrupt ZIP files  
  - Huge files  
  - Invalid YAML rule files  
  - Missing/invalid JSON from CI  
  - No findings returned  
- [ ] **Improve Error Handling:** More stable try/except blocks, user-friendly alerts.
- [ ] **Fix Temporary File Cleanup:** Verify Flask removes temp files after scan completion.
- [ ] **Add YAML Rule Validation:** Prevent crashes from malformed rules.
- [ ] **Add Input Sanitization:** Ensure filenames and rule edits are safe.

### **Priority 3: Feature Enhancements**
- [ ] **Authentication System:** Simple password gate or full Flask-Login integration.
- [ ] **Chart.js Dashboard:** Visualize vulnerabilities per scan.
- [ ] **Search/Filter Past Scans:** By date, severity, rule ID, repo.
- [ ] **PDF Export:** Generate downloadable scan reports.

### **Priority 4: Deployment**
- [ ] **Dockerize Application**
- [ ] **Add Production Config (Gunicorn + Nginx)**
- [ ] **Deploy to AWS / Render / Heroku**
- [ ] **Add Health Check Endpoint**

---

