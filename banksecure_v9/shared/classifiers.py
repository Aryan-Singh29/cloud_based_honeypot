"""
BankSecure — Classifiers  ★ v5
All regex patterns and the classify() function.
"""

import re

SQL_PATTERNS = re.compile(
    r"(\bunion\b.*\bselect\b"
    r"|\bselect\b.*\bfrom\b"
    r"|\bdrop\b.*\btable\b"
    r"|\binsert\b.*\binto\b"
    r"|\bdelete\b.*\bfrom\b"
    r"|\bupdate\b.*\bset\b"
    r"|--\s*$"
    r"|;\s*(drop|select|insert|update)"
    r"|'\s*(or|and)\s+'?1'?\s*=\s*'?1"
    r"|'\s*or\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"
    r"|\bwaitfor\b.*\bdelay\b"
    r"|\bsleep\s*\("
    r"|\bbenchmark\s*\("
    r"|0x[0-9a-fA-F]{4,}"
    r"|char\s*\(\s*\d+"
    r"|concat\s*\("
    r"|information_schema"
    r"|sys\.tables"
    r"|pg_sleep"
    r"|load_file\s*\("
    r"|into\s+outfile"
    r"|\bexec\s*\("
    r"|\bxp_cmdshell\b"
    r"|\bcast\s*\("
    r"|\bconvert\s*\()",
    re.IGNORECASE
)

XSS_PATTERNS = re.compile(
    r"(<script[\s>]"
    r"|javascript\s*:"
    r"|on\w+\s*=\s*['\"]"
    r"|<iframe[\s>]"
    r"|<img[^>]+onerror"
    r"|alert\s*\("
    r"|document\.cookie"
    r"|eval\s*\("
    r"|expression\s*\()",
    re.IGNORECASE
)

SESSION_HIJACK_PATTERNS = re.compile(
    r"(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|session[_\-]?id|auth[_\-]?token"
    r"|bearer\s+[a-zA-Z0-9\-_\.]{20,}"
    r"|[a-f0-9]{32,64}"
    r"|eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}"
    r"|[a-zA-Z0-9\+\/]{40,}={0,2})",
    re.IGNORECASE
)

BREACH_PW_PATTERNS = re.compile(
    r"^[A-Za-z][a-z]+[A-Z]?\d{2,4}[!@#\$\*]?$"
    r"|^[A-Z][a-z]+@\d{3,}$"
    r"|^[A-Za-z0-9]{6,}(123|1234|12345|!\d*)$",
    re.IGNORECASE
)

SUSPICIOUS_UA_PATTERNS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|python-requests|python-urllib"
    r"|curl\/|wget\/|scrapy|hydra|medusa|burpsuite|dirbuster"
    r"|gobuster|wfuzz|nuclei|metasploit|havij|acunetix"
    r"|nessus|openvas|w3af|skipfish|arachni)",
    re.IGNORECASE
)


def classify(username: str, password: str) -> str:
    """Classify the primary attack pattern. Order = most specific first."""
    u  = username.strip()
    pw = password

    if SQL_PATTERNS.search(u) or SQL_PATTERNS.search(pw):
        return "sql_injection"
    if XSS_PATTERNS.search(u) or XSS_PATTERNS.search(pw):
        return "xss_attempt"
    if SESSION_HIJACK_PATTERNS.search(u) or SESSION_HIJACK_PATTERNS.search(pw):
        return "session_hijacking"
    if re.search(r"[@]", u) and "." in u:
        return "credential_stuffing"
    if BREACH_PW_PATTERNS.match(pw) and len(pw) >= 8:
        return "credential_stuffing"
    if len(pw) <= 4:
        return "dictionary_attack"
    return "brute_force"
