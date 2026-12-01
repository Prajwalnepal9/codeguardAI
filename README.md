CodeGuard AI

A lightweight code scanner that checks uploaded source files for common security issues. It reads code as text and does not execute it.

Run locally

Requires Python 3.10 or later.

bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m uvicorn main:app --reload --host 127.0.0.1 --port 8000


Open <http://127.0.0.1:8000> in your browser. The SQLite database is created locally when the application starts and is not included in the repository.
