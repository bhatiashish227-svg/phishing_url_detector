from django.conf import settings
from django.db import models


class URLScan(models.Model):
    """Stores a single static heuristic URL scan result and full rule breakdown."""

    class Classification(models.TextChoices):
        LEGITIMATE = "legitimate", "Legitimate"
        SUSPICIOUS = "suspicious", "Suspicious"
        HIGH_RISK = "high_risk", "High Risk"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="url_scans",
    )
    original_url = models.CharField(max_length=2048)
    normalized_url = models.CharField(max_length=2048)
    scheme = models.CharField(max_length=16)
    hostname = models.CharField(max_length=255, db_index=True)
    risk_score = models.PositiveSmallIntegerField(help_text="Heuristic risk score from 0 to 100.")
    classification = models.CharField(
        max_length=20,
        choices=Classification.choices,
        db_index=True,
    )
    findings = models.JSONField(default=list, help_text="Rule-by-rule transparent analysis breakdown.")
    components = models.JSONField(default=dict, help_text="Decomposed URL components for anatomy inspection.")
    triggered_count = models.PositiveSmallIntegerField(default=0)
    total_rules = models.PositiveSmallIntegerField(default=8)
    url_length = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "URL Scan"
        verbose_name_plural = "URL Scans"
        indexes = [
            models.Index(fields=["user", "-created_at"], name="scanner_user_created_idx"),
            models.Index(fields=["user", "classification"], name="scanner_user_class_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.hostname} — {self.risk_score}/100 ({self.get_classification_display()})"

    @property
    def badge_class(self) -> str:
        """CSS modifier matching the classification severity."""
        return {
            self.Classification.LEGITIMATE: "legit",
            self.Classification.SUSPICIOUS: "suspicious",
            self.Classification.HIGH_RISK: "high-risk",
        }.get(self.classification, "suspicious")

    @property
    def safe_advisory(self) -> str:
        """Honest, heuristic-aware guidance for each classification tier."""
        if self.classification == self.Classification.HIGH_RISK:
            return (
                "High Risk: Multiple strong phishing indicators were detected. Do not open this link "
                "or enter credentials. Verify any claim directly via an official bookmark or phone number."
            )
        if self.classification == self.Classification.SUSPICIOUS:
            return (
                "Suspicious: Several unusual URL patterns were triggered. Avoid entering sensitive "
                "information until you independently verify the registered domain and sender."
            )
        return (
            "Legitimate (Low Heuristic Risk): Few or no lexical phishing indicators were found. "
            "Heuristic checks are not 100% accurate—still confirm the sender and domain before signing in."
        )
