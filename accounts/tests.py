from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

User = get_user_model()


class AccountsAuthTests(TestCase):
    def setUp(self):
        self.username = "analyst1"
        self.email = "analyst1@example.com"
        self.password = "Str0ng!Pass2026"

    def test_register_creates_user_and_logs_in(self):
        response = self.client.post(
            reverse("accounts:register"),
            {
                "username": self.username,
                "email": self.email,
                "password1": self.password,
                "password2": self.password,
            },
        )
        self.assertRedirects(response, reverse("scanner:dashboard"))
        self.assertTrue(User.objects.filter(username=self.username, email=self.email).exists())
        self.assertIn("_auth_user_id", self.client.session)

    def test_register_rejects_duplicate_email(self):
        User.objects.create_user(username="existing", email=self.email, password=self.password)
        response = self.client.post(
            reverse("accounts:register"),
            {
                "username": "seconduser",
                "email": self.email.upper(),
                "password1": self.password,
                "password2": self.password,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFormError(
            response.context["form"],
            "email",
            "An account with this email address already exists.",
        )

    def test_login_and_logout_flow(self):
        User.objects.create_user(username=self.username, email=self.email, password=self.password)

        login_resp = self.client.post(
            reverse("accounts:login"),
            {"username": self.username, "password": self.password},
        )
        self.assertRedirects(login_resp, reverse("scanner:dashboard"))

        # GET logout must not log out (CSRF-protected POST-only)
        get_logout = self.client.get(reverse("accounts:logout"))
        self.assertEqual(get_logout.status_code, 405)
        self.assertIn("_auth_user_id", self.client.session)

        post_logout = self.client.post(reverse("accounts:logout"))
        self.assertRedirects(post_logout, reverse("accounts:login"))
        self.assertNotIn("_auth_user_id", self.client.session)
