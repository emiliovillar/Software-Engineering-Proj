# 🛡️ Semgrep Web Analysis Tool

## 🚀 Project Overview

This project is a straightforward, self-hosted **Flask** web application that provides a user-friendly frontend for the powerful static code analysis tool, **Semgrep**.

It allows developers to:
1.  **Customize** and save Semgrep rules written in YAML.
2.  **Upload** code files (individually or as a ZIP archive).
3.  **Execute** the analysis and instantly view the security and code clean-up findings via a web interface.

This tool is ideal for quick, local security checks and maintaining custom code quality standards.

---

## ✨ Features

* **Rule Management:** Edit, update, and persist custom Semgrep rules through a text area on the main page, stored locally in `rules/custom.yml`.
* **Flexible Scanning:** Supports scanning of single or multiple source code files, or entire projects compressed into a `.zip` archive.
* **Core Analysis:** Leverages the installed Semgrep CLI for robust security risk assessment and code pattern analysis.
* **Clear Reporting:** Displays findings with severity, rule ID, detailed message, file location, and the relevant code snippet in a web table.
* **Minimal API:** Includes a basic JSON API endpoint (`/api/scan`) for potential headless integration.

---

## 🛠️ Getting Started

### Prerequisites

Ensure you have the following installed on your system:

1.  **Python 3.8+**
2.  **`pip`** (Python package installer)
3.  **Semgrep CLI:** The `semgrep` executable must be installed and available in your system's PATH. You can install it via pip:

    ```bash
    pip install semgrep
    ```

### Installation and Setup

1.  **Project Files:** Ensure you have `app.py`, `results.html`, and any required template files in your project directory.
2.  **Install Flask:**

    ```bash
    pip install Flask
    ```
3.  **Run the application:**

    ```bash
    python app.py
    ```

The application will start the development server, typically accessible at: `http://127.0.0.1:5000/`.

---

## 💻 Usage

### 1. Managing Rules

1.  Navigate to the application root (`/`). The content of `rules/custom.yml` will be displayed.
2.  Edit the YAML content to define or modify your security and code quality rules.
3.  Click **"Update Rules"** to save your changes to the local file system.

### 2. Scanning Code

1.  On the main page, use the file upload fields.
2.  You can select individual files or a single `.zip` file containing your project.
3.  Click **"Run Scan"** (posts data to `/scan`).

The Flask application will temporarily save/extract the code to the `uploads/` directory, execute the `semgrep` command with your custom rules, and then clean up the temporary directory.

### 3. Viewing Results

The **Results Page** (rendered by `results.html`) is displayed, showing a table summarizing the findings:

* **Rule:** The Semgrep rule ID.
* **Severity:** The severity level (e.g., `ERROR`, `WARNING`).
* **Message:** The message defined in the rule.
* **File:Line:** The exact location of the finding.
* **Snippet:** The code block that triggered the match.

---

## ⚙️ Project Structure

The key files and directories are:

| Path | Purpose |
| :--- | :--- |
| `app.py` | Contains all Flask routing, file handling, and the logic to execute Semgrep via `subprocess.run()`. |
| `rules/custom.yml` | The user-editable file that stores the Semgrep rule configuration. |
| `uploads/` | A temporary directory for storing uploaded source code files during a scan. |
| `results.html` | The Jinja2 template used to format and display the analysis findings. |

***

⚠️ **Security Note:** The current `app.py` uses a placeholder secret key: `app.config['SECRET_KEY'] = 'dev-change-me'`. **Do not** use this value in a production environment. Use a strong, randomly generated key for any public or production deployment.
