# 🔐 Security & OWASP ZAP DAST Automation

> Shift-left automated **DAST (Dynamic Application Security Testing)** and **HTTP Security Header** verification gate for CI/CD pipelines.

## ✨ Capabilities
- **OWASP ZAP Baseline CI**: Automated passive/active vulnerability scanning with rule severity policies (`zap-rules.tsv`).
- **Automated Security Header Assertions**: Pytest suite verifying `HSTS`, `X-Frame-Options` / `CSP frame-ancestors`, `X-Content-Type-Options`, and server header leaks.

## 🚀 Quick Start
```bash
pip install -r requirements.txt
TARGET_URL=https://your-staging-app.com pytest -v
```
