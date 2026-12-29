"""
Safe, non-routable local/RFC-reserved test URLs for academic demonstration.
Uses RFC 2606 (.example / example.com), RFC 5737 TEST-NET-1 (192.0.2.x),
and synthetic shortener/lure paths. Never automatically visited.
"""

SAFE_TEST_EXAMPLES = [
    {
        "key": "legit_docs",
        "title": "Clean Documentation Link",
        "expected": "Legitimate",
        "expected_class": "legit",
        "url": "https://www.example.com/docs/getting-started",
        "notes": "HTTPS, clean domain, normal length, 1 standard subdomain ('www'), no lure keywords.",
    },
    {
        "key": "legit_portal",
        "title": "University Portal (Mock)",
        "expected": "Legitimate",
        "expected_class": "legit",
        "url": "https://library.example.edu/resources/2026/catalog",
        "notes": "HTTPS, single functional subdomain, straightforward path, no obfuscation.",
    },
    {
        "key": "susp_shortener",
        "title": "Shortened Link + HTTP",
        "expected": "Suspicious",
        "expected_class": "suspicious",
        "url": "http://bit.ly/demo-safe-test",
        "notes": "Triggers Missing HTTPS (+15) and URL Shortener (+15) = 30/100.",
    },
    {
        "key": "susp_subdomains",
        "title": "Multi-Subdomain Login Lure",
        "expected": "Suspicious",
        "expected_class": "suspicious",
        "url": "https://secure.login.account.example.com/verify",
        "notes": "Triggers Excessive Subdomains (+15) and Suspicious Keywords (+20) = 35/100.",
    },
    {
        "key": "high_ip_lure",
        "title": "RFC 5737 TEST-NET IP Phishing Lure",
        "expected": "High Risk",
        "expected_class": "high-risk",
        "url": "http://192.0.2.45:8080/secure/login/verify-account?password=reset&urgent=1",
        "notes": "HTTP + TEST-NET IPv4 + non-standard port + multiple credential keywords.",
    },
    {
        "key": "high_at_mask",
        "title": "Credential Masking '@' + Long Lure",
        "expected": "High Risk",
        "expected_class": "high-risk",
        "url": "http://paypal.com@secure-login-update-account.verify.example.tk/banking/confirm//signin?session=abc123&token=xyz789&otp=required&step=2",
        "notes": "Demonstrates '@' masking, HTTP, suspicious TLD (.tk), hyphens, '//' path, long URL, and lure keywords.",
    },
]

SAFE_EXAMPLES_BY_KEY = {item["key"]: item for item in SAFE_TEST_EXAMPLES}
