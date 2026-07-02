# 🛡️ Educational SQL Injection Scanner

A lightweight, multithreaded Python tool to probe web inputs (URL parameters & HTML forms) for common SQL Injection vulnerabilities (Error-based, Boolean-based, Time-based, UNION-based).

## ⚠️ Legal & Ethical Disclaimer
This tool is intended strictly for educational purposes and authorized security testing.

Use only on:
- Local lab environments
- DVWA
- OWASP Juice Shop
- Applications you own or have written permission to test

Unauthorized scanning is illegal.

---

## ✨ Features

- Input discovery from URL parameters and HTML forms
- Error-based SQLi detection
- Boolean-based SQLi detection
- Time-based SQLi detection
- UNION-based SQLi detection
- Multithreaded scanning
- Rate limiting
- JSON + log reporting

---

## 🛠️ Installation

```bash
git clone https://github.com/yourusername/sqli-scanner.git
cd sqli-scanner
pip install -r requirements.txt
```

---

## 🚀 Usage

```bash
python sqli_scanner.py -u "http://localhost/vulnerabilities/sqli/?id=1&Submit=Submit" --cookie "security=low; PHPSESSID=your_session_id" --rate 5 --workers 4
```

---

## 🧪 DVWA Setup

```bash
docker run -d -p 80:80 --name dvwa vulnerables/web-dvwa
```

1. Open:
   http://localhost/setup.php

2. Create / Reset Database

3. Login:
   - Username: admin
   - Password: password

4. Set DVWA security level to Low

5. Copy your PHPSESSID cookie and run the scanner

---

## 📄 License

MIT License
