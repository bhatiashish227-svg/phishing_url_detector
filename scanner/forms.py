from django import forms

from .analyzer import MAX_URL_LENGTH, validate_url_syntax


class URLScanForm(forms.Form):
    """
    Validates user-submitted URLs strictly for offline static inspection.
    Does not use Django's URLField auto-network logic or allow non-HTTP(S) schemes.
    """

    url = forms.CharField(
        max_length=MAX_URL_LENGTH,
        required=True,
        strip=True,
        label="Target URL",
        error_messages={
            "required": "Please enter a URL to scan.",
            "max_length": f"URL cannot exceed {MAX_URL_LENGTH} characters.",
        },
        widget=forms.TextInput(
            attrs={
                "class": "form-control cyber-input cyber-url-input",
                "placeholder": "https://www.example.com/account",
                "autocomplete": "off",
                "spellcheck": "false",
                "aria-label": "URL to inspect",
                "id": "id_url",
            }
        ),
    )

    def clean_url(self) -> str:
        raw_url = self.cleaned_data.get("url", "")
        try:
            return validate_url_syntax(raw_url)
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from exc
