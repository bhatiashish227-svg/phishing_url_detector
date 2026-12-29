from django.db import migrations, models
import django.db.models.deletion
from django.conf import settings


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="URLScan",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("original_url", models.CharField(max_length=2048)),
                ("normalized_url", models.CharField(max_length=2048)),
                ("scheme", models.CharField(max_length=16)),
                ("hostname", models.CharField(db_index=True, max_length=255)),
                (
                    "risk_score",
                    models.PositiveSmallIntegerField(
                        help_text="Heuristic risk score from 0 to 100."
                    ),
                ),
                (
                    "classification",
                    models.CharField(
                        choices=[
                            ("legitimate", "Legitimate"),
                            ("suspicious", "Suspicious"),
                            ("high_risk", "High Risk"),
                        ],
                        db_index=True,
                        max_length=20,
                    ),
                ),
                (
                    "findings",
                    models.JSONField(
                        default=list,
                        help_text="Rule-by-rule transparent analysis breakdown.",
                    ),
                ),
                (
                    "components",
                    models.JSONField(
                        default=dict,
                        help_text="Decomposed URL components for anatomy inspection.",
                    ),
                ),
                ("triggered_count", models.PositiveSmallIntegerField(default=0)),
                ("total_rules", models.PositiveSmallIntegerField(default=8)),
                ("url_length", models.PositiveIntegerField(default=0)),
                ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
                (
                    "user",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="url_scans",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "verbose_name": "URL Scan",
                "verbose_name_plural": "URL Scans",
                "ordering": ["-created_at"],
            },
        ),
        migrations.AddIndex(
            model_name="urlscan",
            index=models.Index(
                fields=["user", "-created_at"], name="scanner_user_created_idx"
            ),
        ),
        migrations.AddIndex(
            model_name="urlscan",
            index=models.Index(
                fields=["user", "classification"], name="scanner_user_class_idx"
            ),
        ),
    ]
