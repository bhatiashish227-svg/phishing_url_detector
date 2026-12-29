"""
Static, rule-based phishing URL analysis engine.

IMPORTANT SECURITY DESIGN:
- This module performs ONLY offline lexical and structural analysis.
- It NEVER makes HTTP requests, performs DNS lookups, opens sockets,
  or executes/redirects to any user-supplied URL.
- Heuristic scoring is NOT 100% accurate. False positives and false negatives
  are possible; results should always be combined with user judgment.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = frozenset({"http", "https"})

# Well-known URL shortening domains (matched statically, never resolved).
URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "rebrand.ly",
        "soo.gd",
        "s.id",
        "v.gd",
        "bit.do",
        "lnkd.in",
        "adf.ly",
        "trib.al",
        "bl.ink",
    }
)

# Credential, account-takeover, payment, and urgency terms commonly abused in phishing lures.
SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "bank",
    "wallet",
    "password",
    "passcode",
    "confirm",
    "suspended",
    "suspend",
    "unlock",
    "billing",
    "invoice",
    "payment",
    "urgent",
    "alert",
    "otp",
    "mfa",
    "webscr",
    "recover",
    "recovery",
    "credential",
    "prize",
    "reward",
    "claim",
    "bonus",
    "support-desk",
)

# High-abuse or deceptive top-level domains seen frequently in phishing campaigns.
SUSPICIOUS_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "click",
        "top",
        "xyz",
        "buzz",
        "rest",
        "work",
        "support",
        "monster",
        "cfd",
        "sbs",
    }
)

# Common brand-style terms often placed inside attacker subdomains for visual spoofing.
BRAND_LURE_TERMS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "bank",
    "chase",
    "wellsfargo",
    "citibank",
    "sbi",
    "hdfc",
    "icici",
    "github",
    "office365",
    "outlook",
    "dropbox",
    "dhl",
    "fedex",
)

# Subset of common multi-label public suffixes for accurate subdomain counting without network lists.
MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.in",
        "net.in",
        "org.in",
        "ac.in",
        "gov.in",
        "edu.in",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.nz",
        "com.br",
        "co.za",
    }
)

TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9-]+", re.IGNORECASE)
PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
DECIMAL_IP_RE = re.compile(r"^\d{8,10}$")
HEX_IP_RE = re.compile(r"^0x[0-9a-fA-F]{6,8}$", re.IGNORECASE)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# Classification thresholds
THRESHOLD_SUSPICIOUS = 30
THRESHOLD_HIGH_RISK = 60

CLASSIFICATION_LEGITIMATE = "legitimate"
CLASSIFICATION_SUSPICIOUS = "suspicious"
CLASSIFICATION_HIGH_RISK = "high_risk"

CLASSIFICATION_LABELS = {
    CLASSIFICATION_LEGITIMATE: "Legitimate",
    CLASSIFICATION_SUSPICIOUS: "Suspicious",
    CLASSIFICATION_HIGH_RISK: "High Risk",
}


@dataclass(frozen=True)
class RuleFinding:
    code: str
    name: str
    triggered: bool
    severity: str  # info | low | medium | high
    points: int
    max_points: int
    evidence: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    risk_score: int
    classification: str
    classification_label: str
    url_length: int
    triggered_count: int
    total_rules: int
    findings: list[RuleFinding] = field(default_factory=list)
    components: dict[str, Any] = field(default_factory=dict)

    def findings_as_dicts(self) -> list[dict[str, Any]]:
        return [f.to_dict() for f in self.findings]


def validate_url_syntax(raw_url: str) -> str:
    """
    Validate and clean a submitted URL string without performing network operations.
    Raises ValueError with a human-readable message if invalid or unsafe.
    """
    if not isinstance(raw_url, str):
        raise ValueError("Please provide a valid URL string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Please enter a URL to analyze.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise ValueError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")

    if CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL contains disallowed control characters.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain spaces.")

    if "://" not in cleaned:
        raise ValueError("Please include the full scheme (http:// or https://).")

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only http:// and https:// URLs are supported for analysis.")

    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname or IP address.")

    # Force port parsing check (raises ValueError on malformed port like :abc or :99999)
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port number.") from exc

    return cleaned


def _split_domain_parts(hostname: str) -> tuple[str, str, str, list[str]]:
    """
    Split a non-IP hostname into (subdomain, registered_domain, tld, subdomain_labels).
    """
    host = hostname.lower().strip(".")
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) <= 1:
        return "", host, "", []

    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in MULTI_PART_SUFFIXES:
        tld = last_two
        registered = ".".join(labels[-3:])
        sub_labels = labels[:-3]
    else:
        tld = labels[-1]
        registered = ".".join(labels[-2:])
        sub_labels = labels[:-2]

    return ".".join(sub_labels), registered, tld, sub_labels


def _is_ip_hostname(hostname: str) -> tuple[bool, str]:
    """Detect IPv4, IPv6, decimal-encoded, and hex-encoded IP literals."""
    candidate = hostname.strip("[]").lower()
    try:
        ip_obj = ipaddress.ip_address(candidate)
        version = f"IPv{ip_obj.version}"
        return True, f"{version} literal ({ip_obj})"
    except ValueError:
        pass

    if DECIMAL_IP_RE.match(candidate):
        try:
            int_val = int(candidate)
            if 0 <= int_val <= 0xFFFFFFFF:
                decoded = ipaddress.IPv4Address(int_val)
                return True, f"Obfuscated decimal IPv4 ({candidate} -> {decoded})"
        except ValueError:
            pass

    if HEX_IP_RE.match(candidate):
        try:
            int_val = int(candidate, 16)
            if 0 <= int_val <= 0xFFFFFFFF:
                decoded = ipaddress.IPv4Address(int_val)
                return True, f"Obfuscated hex IPv4 ({candidate} -> {decoded})"
        except ValueError:
            pass

    # Dotted-hex or octal-like four-part numeric hostnames (e.g., 0177.0.0.1)
    parts = candidate.split(".")
    if len(parts) == 4 and all(re.match(r"^(0x[0-9a-f]+|\d+)$", p) for p in parts):
        return True, f"Numeric/obfuscated IPv4 pattern ({candidate})"

    return False, ""


def _extract_keyword_hits(hostname: str, path: str, query: str, fragment: str) -> list[str]:
    """Find distinct suspicious keywords using separator/word-boundary matching."""
    combined = f"{hostname} {path} {query} {fragment}".lower()
    raw_tokens = set(TOKEN_SPLIT_RE.split(combined))
    # Also include sub-tokens split on hyphens so e.g. 'secure-login' catches 'secure' and 'login'
    expanded_tokens = set(raw_tokens)
    for tok in raw_tokens:
        if "-" in tok:
            expanded_tokens.update(part for part in tok.split("-") if part)

    hits: list[str] = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in expanded_tokens or ("-" in kw and kw in combined):
            hits.append(kw)
    return hits


def _classify_score(score: int) -> str:
    if score >= THRESHOLD_HIGH_RISK:
        return CLASSIFICATION_HIGH_RISK
    if score >= THRESHOLD_SUSPICIOUS:
        return CLASSIFICATION_SUSPICIOUS
    return CLASSIFICATION_LEGITIMATE


def analyze_url(raw_url: str) -> AnalysisResult:
    """
    Perform complete offline heuristic analysis on a URL string.

    Returns an AnalysisResult containing the transparent risk score (0-100),
    classification, rule-by-rule findings, and parsed URL components.
    """
    cleaned = validate_url_syntax(raw_url)
    parsed = urlsplit(cleaned)

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    has_userinfo = "@" in parsed.netloc
    url_length = len(cleaned)

    is_ip, ip_detail = _is_ip_hostname(hostname)
    if is_ip:
        subdomain, registered_domain, tld, sub_labels = "", hostname, "", []
    else:
        subdomain, registered_domain, tld, sub_labels = _split_domain_parts(hostname)

    # Canonicalized display string (no network fetch; lowercase scheme/host).
    netloc_display = hostname
    if ":" in hostname:  # IPv6 literal
        netloc_display = f"[{hostname}]"
    if port is not None:
        netloc_display = f"{netloc_display}:{port}"
    normalized_url = f"{scheme}://{netloc_display}{path}"
    if query:
        normalized_url = f"{normalized_url}?{query}"
    if fragment:
        normalized_url = f"{normalized_url}#{fragment}"

    findings: list[RuleFinding] = []

    # 1. Missing HTTPS (max 15)
    if scheme != "https":
        findings.append(
            RuleFinding(
                code="missing_https",
                name="Missing HTTPS",
                triggered=True,
                severity="medium",
                points=15,
                max_points=15,
                evidence=f"Scheme is '{scheme}://'",
                explanation=(
                    "The URL uses unencrypted HTTP instead of HTTPS. Traffic can be intercepted "
                    "or altered in transit. Note that HTTPS alone does not prove a site is safe."
                ),
            )
        )
    else:
        findings.append(
            RuleFinding(
                code="missing_https",
                name="Missing HTTPS",
                triggered=False,
                severity="info",
                points=0,
                max_points=15,
                evidence="Scheme is 'https://'",
                explanation="Uses HTTPS transport scheme. (Remember: phishing sites can also obtain TLS certificates.)",
            )
        )

    # 2. IP Address in Hostname (max 25)
    if is_ip:
        findings.append(
            RuleFinding(
                code="ip_hostname",
                name="IP Address in Hostname",
                triggered=True,
                severity="high",
                points=25,
                max_points=25,
                evidence=ip_detail,
                explanation=(
                    "Legitimate public websites rarely ask users to log in via a raw or obfuscated "
                    "IP address. Attackers use IP hosts to evade domain-based blocklists."
                ),
            )
        )
    else:
        findings.append(
            RuleFinding(
                code="ip_hostname",
                name="IP Address in Hostname",
                triggered=False,
                severity="info",
                points=0,
                max_points=25,
                evidence=f"Domain name used: '{hostname}'",
                explanation="Hostname uses a domain name rather than a raw or obfuscated IP address.",
            )
        )

    # 3. Unusual URL Length (max 15)
    if url_length >= 110:
        length_pts, length_sev, length_trig = 15, "high", True
        length_exp = "Very long URLs (110+ characters) are frequently used to obscure the true domain or pack tracking/phishing parameters."
    elif url_length >= 75:
        length_pts, length_sev, length_trig = 8, "medium", True
        length_exp = "Moderately long URL (75–109 characters). Long links can hide suspicious paths or parameters on narrow screens."
    else:
        length_pts, length_sev, length_trig = 0, "info", False
        length_exp = "URL length is within the normal range (under 75 characters)."

    findings.append(
        RuleFinding(
            code="url_length",
            name="Unusual URL Length",
            triggered=length_trig,
            severity=length_sev,
            points=length_pts,
            max_points=15,
            evidence=f"{url_length} characters",
            explanation=length_exp,
        )
    )

    # 4. Suspicious Keywords (max 20)
    keyword_hits = _extract_keyword_hits(hostname, path, query, fragment)
    if len(keyword_hits) >= 3:
        kw_pts, kw_sev, kw_trig = 20, "high", True
    elif len(keyword_hits) == 2:
        kw_pts, kw_sev, kw_trig = 14, "medium", True
    elif len(keyword_hits) == 1:
        kw_pts, kw_sev, kw_trig = 7, "low", True
    else:
        kw_pts, kw_sev, kw_trig = 0, "info", False

    findings.append(
        RuleFinding(
            code="suspicious_keywords",
            name="Suspicious Keywords",
            triggered=kw_trig,
            severity=kw_sev,
            points=kw_pts,
            max_points=20,
            evidence=(
                f"Matched {len(keyword_hits)}: {', '.join(keyword_hits[:8])}"
                + ("..." if len(keyword_hits) > 8 else "")
                if keyword_hits
                else "No high-risk lure keywords detected"
            ),
            explanation=(
                "Phishing URLs commonly include urgency or credential terms (e.g., login, verify, "
                "account, password, suspended) to trick users into acting quickly."
            ),
        )
    )

    # 5. Excessive Subdomains (max 15)
    # Example: www.example.com -> 1 label (normal). a.b.example.com -> 2 labels. a.b.c.example.com -> 3 labels.
    sub_count = len(sub_labels)
    if sub_count >= 3:
        sub_pts, sub_sev, sub_trig = 15, "high", True
        sub_exp = "Three or more subdomain levels are commonly used to push the real registered domain out of view on mobile or desktop bars."
    elif sub_count == 2:
        sub_pts, sub_sev, sub_trig = 8, "medium", True
        sub_exp = "Multiple subdomain levels detected. Verify that the registered domain at the end actually belongs to the expected organization."
    else:
        sub_pts, sub_sev, sub_trig = 0, "info", False
        sub_exp = "Subdomain nesting level looks normal."

    findings.append(
        RuleFinding(
            code="excessive_subdomains",
            name="Excessive Subdomains",
            triggered=sub_trig,
            severity=sub_sev,
            points=sub_pts,
            max_points=15,
            evidence=(
                f"{sub_count} subdomain level(s): '{subdomain}'"
                if sub_count
                else ("Not applicable (IP literal)" if is_ip else "0 subdomain levels")
            ),
            explanation=sub_exp,
        )
    )

    # 6. URL Shortener (max 15)
    is_shortener = any(
        hostname == short or hostname.endswith(f".{short}") for short in URL_SHORTENERS
    )
    findings.append(
        RuleFinding(
            code="url_shortener",
            name="URL Shortener",
            triggered=is_shortener,
            severity="medium" if is_shortener else "info",
            points=15 if is_shortener else 0,
            max_points=15,
            evidence=f"Shortener domain '{hostname}'" if is_shortener else "Not a known URL shortener",
            explanation=(
                "Shortened links mask the final destination. Attackers use them to hide malicious "
                "domains until after the user clicks. This scanner never follows redirects."
                if is_shortener
                else "Does not match the built-in list of common URL shortening services."
            ),
        )
    )

    # 7. Suspicious Special Characters & Encoding (max 20)
    special_points = 0
    special_signals: list[str] = []

    if has_userinfo:
        special_points += 15
        special_signals.append("'@' credential-masking syntax in authority (+15)")

    if any(label.startswith("xn--") for label in hostname.split(".")):
        special_points += 10
        special_signals.append("Punycode 'xn--' IDN label (+10)")

    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        special_points += 8
        special_signals.append(f"Non-standard port :{port} (+8)")

    if "//" in path:
        special_points += 5
        special_signals.append("Repeated '//' inside path (+5)")

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        special_points += 5
        special_signals.append(f"{hyphen_count} hyphens in hostname (+5)")

    encoded_tokens = PERCENT_ENCODING_RE.findall(cleaned)
    if len(encoded_tokens) >= 3:
        special_points += 5
        special_signals.append(f"{len(encoded_tokens)} percent-encoded sequences (+5)")

    query_pairs = parse_qsl(query, keep_blank_values=True) if query else []
    delimiter_count = sum(cleaned.count(ch) for ch in ("?", "&", "=", ";"))
    if len(query_pairs) >= 4 or delimiter_count >= 8:
        special_points += 5
        special_signals.append(f"Dense query/delimiters ({len(query_pairs)} params, {delimiter_count} delimiters) (+5)")

    special_points = min(20, special_points)
    special_triggered = special_points > 0
    if special_points >= 12:
        special_sev = "high"
    elif special_points >= 6:
        special_sev = "medium"
    elif special_points > 0:
        special_sev = "low"
    else:
        special_sev = "info"

    findings.append(
        RuleFinding(
            code="special_characters",
            name="Suspicious Special Characters",
            triggered=special_triggered,
            severity=special_sev,
            points=special_points,
            max_points=20,
            evidence="; ".join(special_signals) if special_signals else "No deceptive characters or obfuscation markers",
            explanation=(
                "Checks for '@'-symbol destination masking, punycode lookalikes (xn--), unusual ports, "
                "extra '//' redirects in paths, excessive hyphens, percent-encoding, and dense query strings."
            ),
        )
    )

    # 8. Domain Structure & TLD Anomalies (max 10)
    domain_points = 0
    domain_signals: list[str] = []

    if tld and tld.split(".")[-1] in SUSPICIOUS_TLDS:
        domain_points += 6
        domain_signals.append(f"High-abuse/confusing TLD '.{tld}' (+6)")

    if subdomain and not is_ip:
        sub_lower = subdomain.lower()
        reg_lower = registered_domain.lower()
        spoofed_brands = [b for b in BRAND_LURE_TERMS if b in sub_lower and b not in reg_lower]
        if spoofed_brands:
            domain_points += 4
            domain_signals.append(
                f"Brand-like term in subdomain ({', '.join(spoofed_brands[:3])}) outside '{registered_domain}' (+4)"
            )

    domain_points = min(10, domain_points)
    domain_triggered = domain_points > 0
    domain_sev = "medium" if domain_points >= 6 else ("low" if domain_points > 0 else "info")

    findings.append(
        RuleFinding(
            code="domain_anomalies",
            name="Domain Structure & TLD Risk",
            triggered=domain_triggered,
            severity=domain_sev,
            points=domain_points,
            max_points=10,
            evidence="; ".join(domain_signals) if domain_signals else "Standard TLD and subdomain alignment",
            explanation=(
                "Flags top-level domains frequently abused in phishing campaigns and brand-like names "
                "placed inside subdomains when the actual registered domain is unrelated."
            ),
        )
    )

    raw_total = sum(f.points for f in findings)
    risk_score = min(100, raw_total)
    classification = _classify_score(risk_score)
    triggered_count = sum(1 for f in findings if f.triggered)

    components = {
        "scheme": scheme,
        "has_userinfo": has_userinfo,
        "hostname": hostname,
        "subdomain": subdomain or "—",
        "registered_domain": registered_domain or "—",
        "tld": f".{tld}" if tld else "—",
        "port": str(port) if port is not None else f"{default_port} (default)",
        "path": path or "/",
        "query": query or "—",
        "fragment": fragment or "—",
        "query_params_count": len(query_pairs),
        "is_ip": is_ip,
        "raw_score": raw_total,
    }

    return AnalysisResult(
        original_url=cleaned,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        risk_score=risk_score,
        classification=classification,
        classification_label=CLASSIFICATION_LABELS[classification],
        url_length=url_length,
        triggered_count=triggered_count,
        total_rules=len(findings),
        findings=findings,
        components=components,
    )
