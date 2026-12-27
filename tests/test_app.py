"""Basic checks for the NetGuard login demonstration."""

import re
import unittest

from werkzeug.security import check_password_hash

from app import app, configure_login


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.password = "dummy-test-password"
        configure_login(self.password)
        self.client = app.test_client()

    def token(self, response):
        match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
        self.assertIsNotNone(match)
        return match.group(1)

    def login(self, password):
        token = self.token(self.client.get("/login"))
        return self.client.post(
            "/login", data={"username": "student", "password": password, "csrf_token": token}
        )

    def test_password_is_hashed(self):
        password_hash = app.config["PASSWORD_HASH"]
        self.assertTrue(password_hash.startswith("scrypt:"))
        self.assertNotIn(self.password, password_hash)
        self.assertTrue(check_password_hash(password_hash, self.password))

    def test_dashboard_requires_login(self):
        self.assertEqual(self.client.get("/dashboard").location, "/login")

    def test_login_and_logout(self):
        self.assertEqual(self.login(self.password).location, "/dashboard")
        dashboard = self.client.get("/dashboard")
        self.assertIn(b"Welcome, student.", dashboard.data)
        self.assertIn(b"Unencrypted", dashboard.data)
        self.assertEqual(dashboard.headers["Cache-Control"], "no-store")
        response = self.client.post("/logout", data={"csrf_token": self.token(dashboard)})
        self.assertEqual(response.location, "/login")
        self.assertEqual(self.client.get("/dashboard").location, "/login")

    def test_incorrect_password(self):
        self.assertEqual(self.login("incorrect").status_code, 401)
        self.assertEqual(self.client.get("/dashboard").location, "/login")

    def test_post_requests_require_form_token(self):
        self.assertEqual(self.client.post("/login").status_code, 400)
        self.login(self.password)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_transport_labels_and_cookie_flags(self):
        http = self.client.get("/login")
        self.assertRegex(http.get_data(as_text=True), r'transport-plain">\s*HTTP\s*</span>')
        self.assertNotIn("Secure", http.headers["Set-Cookie"])

        configure_login(self.password, https=True)
        https = app.test_client().get("/login", base_url="https://127.0.0.1")
        self.assertRegex(https.get_data(as_text=True), r'transport-secure">\s*HTTPS\s*</span>')
        for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, https.headers["Set-Cookie"])

    def test_login_assets_are_served(self):
        for path in ("/static/lab.css", "/static/lab.js"):
            with self.subTest(path=path):
                with self.client.get(path) as response:
                    self.assertEqual(response.status_code, 200)
