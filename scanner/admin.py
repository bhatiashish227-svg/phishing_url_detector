from django.contrib import admin
from django.utils.html import format_html

from .models import URLScan


@admin.register(URLScan)
class URLScanAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "hostname",
        "user",
        "risk_score",
        "classification_badge",
        "scheme",
        "triggered_count",
        "url_length",
        "created_at",
    )
    list_filter = ("classification", "scheme", "created_at")
    search_fields = ("hostname", "original_url", "user__username", "user__email")
    ordering = ("-created_at",)
    date_hierarchy = "created_at"
    list_per_page = 25

    readonly_fields = (
        "user",
        "original_url",
        "normalized_url",
        "scheme",
        "hostname",
        "risk_score",
        "classification",
        "triggered_count",
        "total_rules",
        "url_length",
        "components",
        "findings",
        "created_at",
    )

    fieldsets = (
        (
            "Scan Summary",
            {
                "fields": (
                    "user",
                    "classification",
                    "risk_score",
                    "triggered_count",
                    "total_rules",
                    "created_at",
                )
            },
        ),
        (
            "URL Details",
            {
                "fields": (
                    "original_url",
                    "normalized_url",
                    "scheme",
                    "hostname",
                    "url_length",
                )
            },
        ),
        (
            "Forensic Breakdown (JSON)",
            {
                "classes": ("collapse",),
                "fields": ("components", "findings"),
            },
        ),
    )

    @admin.display(description="Classification", ordering="classification")
    def classification_badge(self, obj: URLScan) -> str:
        colors = {
            URLScan.Classification.LEGITIMATE: ("#10b981", "rgba(16,185,129,0.16)"),
            URLScan.Classification.SUSPICIOUS: ("#f59e0b", "rgba(245,158,11,0.16)"),
            URLScan.Classification.HIGH_RISK: ("#ef4444", "rgba(239,68,68,0.16)"),
        }
        fg, bg = colors.get(obj.classification, ("#94a3b8", "rgba(148,163,184,0.16)"))
        return format_html(
            '<span style="color:{};background:{};padding:3px 10px;border-radius:999px;'
            'font-weight:600;font-size:11px;display:inline-block;">{}</span>',
            fg,
            bg,
            obj.get_classification_display(),
        )

    def has_add_permission(self, request):
        # Prevent inserting fake scan rows through the admin form.
        return False
