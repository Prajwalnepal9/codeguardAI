# CodeGuard AI

A lightweight code scanner that checks uploaded source files for common security issues. It reads code as text and does not execute it.

## Run locally

Requires Python 3.10 or later.

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000> in your browser. The SQLite database is created locally when the application starts and is not included in the repository.

## Optional AI explanations

Without an API key, findings use the built-in explanations. To enable AI explanations, set `ANTHROPIC_API_KEY` in the environment before starting the server. Keep API keys private and never commit them.

## Notes

The scanner uses heuristic rules and may miss issues or report false positives. Its results are not a guarantee that code is secure.