import re


_RULES = [
 ("SQLI", "SQL injection", "critical", "CWE-89",
  r"(select|insert|update|delete)\b.*(['\"]\s*\+|\.format\(|%s.*%|\{[^}]+\})",
  "The query is built from strings, so user input can change what the SQL does.",
  "Use parameterized queries, e.g. cursor.execute(sql, (value,))."),
 ("SECRET", "Hard-coded secret", "high", "CWE-798",
  r"(api[_-]?key|secret|passwd|password|token)\w*\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
  "Secrets in source code leak through Git history, logs and shared files.",
  "Move it to an environment variable or a secrets manager and rotate the key."),
 ("EVAL", "Dynamic code execution", "high", "CWE-95",
  r"\b(eval|exec)\s*\(",
  "eval/exec run text as code, so attacker-controlled input becomes code.",
  "Remove eval/exec. Parse data with json.loads or ast.literal_eval."),
 ("CMD", "OS command injection", "high", "CWE-78",
  r"os\.system\(|subprocess\.\w+\(.*shell\s*=\s*True",
  "Passing text to a shell lets input add extra commands.",
  "Use subprocess.run([...]) with a list of arguments and shell=False."),
 ("PICKLE", "Unsafe deserialization", "high", "CWE-502",
  r"pickle\.loads?\(",
  "Unpickling untrusted data can execute arbitrary code.",
  "Use JSON, or only unpickle data you created and signed."),
 ("XSS", "Cross-site scripting", "high", "CWE-79",
  r"\.innerHTML\s*=|document\.write\(",
  "Writing untrusted text as HTML lets attackers inject scripts.",
  "Use textContent, or sanitize the HTML first."),
 ("HASH", "Weak hash algorithm", "medium", "CWE-327",
  r"hashlib\.(md5|sha1)\(",
  "MD5 and SHA-1 are broken for security uses such as passwords.",
  "Use bcrypt/argon2 for passwords and SHA-256 for integrity."),
 ("TLS", "Certificate check disabled", "medium", "CWE-295",
  r"verify\s*=\s*False",
  "Turning off TLS verification allows man-in-the-middle attacks.",
  "Remove verify=False and trust the proper certificate."),
 ("DEBUG", "Debug mode enabled", "medium", "CWE-489",
  r"debug\s*=\s*True",
  "Debug mode can expose stack traces and an interactive console.",
  "Read the debug flag from an environment variable, off in production."),
 ("EXCEPT", "Errors silently ignored", "low", "CWE-703",
  r"except\s*\w*\s*:\s*pass\b",
  "Swallowed errors hide failures and leave the program in an unknown state.",
  "Catch specific exceptions and log or handle them."),
]
RULES = [dict(id=a, title=b, sev=c, ref=d, rx=re.compile(e, re.I), why=f, fix=g)
         for a, b, c, d, e, f, g in _RULES]

PLANS = {
 "free": dict(name="Free", max_files=10, max_mb=1,
              features=["10 files per scan", "1 MB per file"]),
 "pro": dict(name="Pro", max_files=500, max_mb=10,
             features=["500 files per scan", "10 MB per file", "ZIP uploads", "AI explanations"]),
 "team": dict(name="Team", max_files=5000, max_mb=50,
              features=["5,000 files per scan", "50 MB per file", "Priority queue", "Shared history"]),
}

WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3}
ORDER = ["critical", "high", "medium", "low"]


def scan_text(name, text):
    """Scan one file's text. The code is only read, never run."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if len(line) > 2000 or s.startswith(("#", "//")):
            continue
        for r in RULES:
            if r["rx"].search(line):
                out.append(dict(file=name, line=n, rule=r["id"], title=r["title"], severity=r["sev"],
                                ref=r["ref"], why=r["why"], fix=r["fix"], snippet=s[:200]))
    return out


def summarize(findings):
    findings.sort(key=lambda f: ORDER.index(f["severity"]))
    counts = {k: sum(f["severity"] == k for f in findings) for k in ORDER}
    score = min(100, sum(WEIGHT[f["severity"]] for f in findings))
    return dict(findings=findings, counts=counts, score=score)
