from collections import Counter

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Avg, Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from .analyzer import analyze_url
from .examples import SAFE_EXAMPLES_BY_KEY, SAFE_TEST_EXAMPLES
from .forms import URLScanForm
from .models import URLScan


def _get_user_scan_queryset(user):
    """Return scans visible to the current user (superusers can inspect all scans)."""
    if user.is_superuser:
        return URLScan.objects.select_related("user").all()
    return URLScan.objects.filter(user=user)


def _compute_dashboard_stats(queryset):
    """Aggregate real SQLite statistics without placeholder or fake data."""
    counts = queryset.aggregate(
        total=Count("id"),
        legitimate=Count("id", filter=Q(classification=URLScan.Classification.LEGITIMATE)),
        suspicious=Count("id", filter=Q(classification=URLScan.Classification.SUSPICIOUS)),
        high_risk=Count("id", filter=Q(classification=URLScan.Classification.HIGH_RISK)),
        avg_score=Avg("risk_score"),
    )

    # Compute real top triggered rules across the user's most recent 200 scans.
    rule_counter: Counter[str] = Counter()
    for findings in queryset.values_list("findings", flat=True)[:200]:
        if isinstance(findings, list):
            for item in findings:
                if item.get("triggered"):
                    rule_counter[item.get("name", "Unknown Rule")] += 1

    top_rules = [
        {"name": name, "count": count}
        for name, count in rule_counter.most_common(6)
    ]

    total = counts["total"] or 0
    avg_score = round(counts["avg_score"], 1) if counts["avg_score"] is not None else 0.0

    return {
        "total": total,
        "legitimate": counts["legitimate"] or 0,
        "suspicious": counts["suspicious"] or 0,
        "high_risk": counts["high_risk"] or 0,
        "avg_score": avg_score,
        "top_rules": top_rules,
    }


@login_required
@require_GET
def dashboard_view(request):
    """Primary dark cybersecurity dashboard showing real scan metrics and quick scanner."""
    qs = _get_user_scan_queryset(request.user)
    stats = _compute_dashboard_stats(qs)
    recent_scans = qs[:8]

    initial = {}
    sample_key = request.GET.get("sample", "")
    if sample_key in SAFE_EXAMPLES_BY_KEY:
        initial["url"] = SAFE_EXAMPLES_BY_KEY[sample_key]["url"]

    form = URLScanForm(initial=initial)

    context = {
        "form": form,
        "stats": stats,
        "chart_distribution": {
            "legitimate": stats["legitimate"],
            "suspicious": stats["suspicious"],
            "high_risk": stats["high_risk"],
        },
        "chart_rules": stats["top_rules"],
        "recent_scans": recent_scans,
        "quick_examples": SAFE_TEST_EXAMPLES[:4],
    }
    return render(request, "scanner/dashboard.html", context)


@login_required
@require_POST
def scan_submit_view(request):
    """Validate and analyze a submitted URL purely offline, persist result to SQLite."""
    form = URLScanForm(request.POST)
    if not form.is_valid():
        qs = _get_user_scan_queryset(request.user)
        stats = _compute_dashboard_stats(qs)
        context = {
            "form": form,
            "stats": stats,
            "chart_distribution": {
                "legitimate": stats["legitimate"],
                "suspicious": stats["suspicious"],
                "high_risk": stats["high_risk"],
            },
            "chart_rules": stats["top_rules"],
            "recent_scans": qs[:8],
            "quick_examples": SAFE_TEST_EXAMPLES[:4],
        }
        return render(request, "scanner/dashboard.html", context, status=400)

    cleaned_url = form.cleaned_data["url"]
    result = analyze_url(cleaned_url)

    scan = URLScan.objects.create(
        user=request.user,
        original_url=result.original_url,
        normalized_url=result.normalized_url,
        scheme=result.scheme,
        hostname=result.hostname[:255],
        risk_score=result.risk_score,
        classification=result.classification,
        findings=result.findings_as_dicts(),
        components=result.components,
        triggered_count=result.triggered_count,
        total_rules=result.total_rules,
        url_length=result.url_length,
    )

    messages.success(
        request,
        f"Static scan completed: {scan.risk_score}/100 ({scan.get_classification_display()}).",
    )
    return redirect("scanner:scan_detail", pk=scan.pk)


@login_required
@require_GET
def scan_detail_view(request, pk: int):
    """Detailed, transparent heuristic breakdown for a single stored scan."""
    qs = _get_user_scan_queryset(request.user)
    scan = get_object_or_404(qs, pk=pk)

    triggered_findings = [f for f in scan.findings if f.get("triggered")]
    passed_findings = [f for f in scan.findings if not f.get("triggered")]

    context = {
        "scan": scan,
        "triggered_findings": triggered_findings,
        "passed_findings": passed_findings,
    }
    return render(request, "scanner/scan_result.html", context)


@login_required
@require_POST
def scan_delete_view(request, pk: int):
    """Delete a stored scan (owner or superuser only, CSRF-protected POST)."""
    qs = _get_user_scan_queryset(request.user)
    scan = get_object_or_404(qs, pk=pk)
    hostname = scan.hostname
    scan.delete()
    messages.info(request, f"Removed scan record for '{hostname}'.")
    return redirect("scanner:history")


@login_required
@require_GET
def history_view(request):
    """Searchable, filterable, sortable, and paginated SQLite scan history."""
    qs = _get_user_scan_queryset(request.user)

    query = request.GET.get("q", "").strip()
    classification = request.GET.get("classification", "").strip()
    sort_by = request.GET.get("sort", "newest").strip()

    if query:
        qs = qs.filter(Q(original_url__icontains=query) | Q(hostname__icontains=query))

    valid_classifications = {c for c, _ in URLScan.Classification.choices}
    if classification in valid_classifications:
        qs = qs.filter(classification=classification)
    else:
        classification = ""

    sort_map = {
        "newest": "-created_at",
        "oldest": "created_at",
        "highest_risk": "-risk_score",
        "lowest_risk": "risk_score",
    }
    qs = qs.order_by(sort_map.get(sort_by, "-created_at"), "-id")

    paginator = Paginator(qs, 12)
    page_obj = paginator.get_page(request.GET.get("page"))

    context = {
        "page_obj": page_obj,
        "query": query,
        "classification": classification,
        "sort_by": sort_by,
        "total_matching": paginator.count,
    }
    return render(request, "scanner/history.html", context)


@login_required
@require_GET
def safe_examples_view(request):
    """Displays RFC-reserved and synthetic URLs safe for offline heuristic testing."""
    return render(request, "scanner/safe_examples.html", {"examples": SAFE_TEST_EXAMPLES})


@login_required
@require_GET
def about_view(request):
    """Transparent methodology, scoring rubric, and honest limitations page."""
    rules_rubric = [
        ("Missing HTTPS", 15, "Flags unencrypted http:// transport. HTTPS alone never guarantees safety."),
        ("IP Address in Hostname", 25, "Detects IPv4, IPv6, decimal, hex, and dotted-numeric IP literals."),
        ("Unusual URL Length", 15, "+8 points for 75–109 characters; +15 points for 110+ characters."),
        ("Suspicious Keywords", 20, "Counts distinct credential, billing, urgency, and account-takeover terms (+7/+14/+20)."),
        ("Excessive Subdomains", 15, "Accounts for common two-part suffixes (.co.uk, .ac.in). +8 for 2 levels; +15 for 3+."),
        ("URL Shortener", 15, "Matches built-in list of common shortening domains without resolving redirects."),
        ("Suspicious Special Characters", 20, "Checks '@', punycode 'xn--', non-standard ports, '//' in path, hyphens, %XX encoding, and dense queries."),
        ("Domain Structure & TLD Risk", 10, "Flags commonly abused TLDs (.tk, .ml, .zip, .xyz, etc.) and brand terms in subdomains."),
    ]
    return render(request, "scanner/about.html", {"rules_rubric": rules_rubric})
