from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.views import LoginView, LogoutView
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from .forms import CyberLoginForm, CyberRegistrationForm


class CyberLoginView(LoginView):
    """Session login view redirecting authenticated users to the dashboard."""

    template_name = "accounts/login.html"
    authentication_form = CyberLoginForm
    redirect_authenticated_user = True


class CyberLogoutView(LogoutView):
    """CSRF-protected POST-only logout view (Django 5 default)."""

    next_page = "accounts:login"

    def post(self, request, *args, **kwargs):
        messages.info(request, "You have been signed out securely.")
        return super().post(request, *args, **kwargs)


@require_http_methods(["GET", "POST"])
def register_view(request):
    """Register a new analyst account and start an authenticated session."""
    if request.user.is_authenticated:
        return redirect("scanner:dashboard")

    if request.method == "POST":
        form = CyberRegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f"Welcome, {user.username}! Your account has been created.")
            return redirect("scanner:dashboard")
    else:
        form = CyberRegistrationForm()

    return render(request, "accounts/register.html", {"form": form})
