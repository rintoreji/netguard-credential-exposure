"""NetGuard's dummy login site for the Wireshark lab."""

import argparse
from getpass import getpass
from pathlib import Path
from secrets import compare_digest, token_hex, token_urlsafe
import ssl

from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from capture_analysis import CaptureError, MAX_CAPTURE_SIZE, analyze_upload

app = Flask(__name__)
LAB_USER = "student"
PROJECT_DIR = Path(__file__).resolve().parent


def configure_login(password, https=False, lab=False):
    """Hash the dummy password and create a fresh session key at startup."""
    app.config.update(
        PASSWORD_HASH=generate_password_hash(password, method="scrypt"),
        SECRET_KEY=token_hex(32),
        SESSION_COOKIE_NAME="netguard_https" if https else "netguard_http",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=https,
        MAX_CONTENT_LENGTH=4096,
        TRAFFIC_ANALYSIS=not lab,
    )


def form_token():
    """Give login and logout forms a token tied to the browser session."""
    if "form_token" not in session:
        session["form_token"] = token_urlsafe(32)
    return session["form_token"]


def check_form_token():
    expected = session.get("form_token")
    submitted = request.form.get("csrf_token", "")
    if not expected or not compare_digest(expected.encode(), submitted.encode()):
        abort(400, description="Reload the page and submit the form again.")


@app.after_request
def prevent_page_caching(response):
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return redirect(url_for("dashboard" if session.get("username") == LAB_USER else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("username") == LAB_USER:
        return redirect(url_for("dashboard"))

    invalid = False
    if request.method == "POST":
        check_form_token()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if username == LAB_USER and check_password_hash(app.config["PASSWORD_HASH"], password):
            session.clear()
            session["username"] = LAB_USER
            return redirect(url_for("dashboard"), code=303)
        invalid = True

    status = 401 if invalid else 200
    return render_template("login.html", csrf_token=form_token(), invalid=invalid), status


@app.get("/dashboard")
def dashboard():
    if session.get("username") != LAB_USER:
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html", username=LAB_USER, csrf_token=form_token(), show_analysis=is_local_analysis()
    )


def is_local_analysis():
    # Check the connection and Host directly. Forwarded headers are ignored.
    return (
        app.config.get("TRAFFIC_ANALYSIS", False)
        and request.remote_addr == "127.0.0.1"
        and request.host.partition(":")[0] in {"127.0.0.1", "localhost"}
    )


@app.route("/traffic", methods=["GET", "POST"])
def traffic():
    if not is_local_analysis():
        abort(404)
    if session.get("username") != LAB_USER:
        return redirect(url_for("login"))

    result = None
    capture_name = None
    error = None
    status = 200
    if request.method == "POST":
        # Leave room for multipart form headers without raising the login limit.
        request.max_content_length = MAX_CAPTURE_SIZE + 64 * 1024
        try:
            check_form_token()
            upload = request.files.get("capture")
            result = analyze_upload(upload)
            capture_name = Path(upload.filename.replace("\\", "/")).name
        except RequestEntityTooLarge:
            error, status = "Capture files must be 20 MiB or smaller.", 413
        except CaptureError as problem:
            error, status = str(problem), problem.status

    return render_template(
        "traffic.html", csrf_token=form_token(), result=result, capture_name=capture_name, error=error
    ), status


@app.post("/logout")
def logout():
    check_form_token()
    session.clear()
    return redirect(url_for("login"), code=303)


def main():
    parser = argparse.ArgumentParser(description="Run the NetGuard login lab.")
    parser.add_argument("--https", action="store_true", help="use lab.crt and lab.key on port 8443")
    parser.add_argument("--lab", action="store_true", help="bind to the Ubuntu host-only IP")
    args = parser.parse_args()

    tls = None
    if args.https:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            tls.load_cert_chain(PROJECT_DIR / "lab.crt", PROJECT_DIR / "lab.key")
        except OSError as error:
            parser.error(f"Could not load lab.crt and lab.key. See the README. {error}")

    try:
        password = getpass(f"Set a dummy password for {LAB_USER}: ")
    except (EOFError, KeyboardInterrupt):
        parser.exit(1, "\nNo dummy password was set.")
    if not 8 <= len(password) <= 128:
        parser.error("Use a dummy password with 8–128 characters.")
    configure_login(password, https=args.https, lab=args.lab)
    del password

    host = "192.168.56.101" if args.lab else "127.0.0.1"
    app.run(host=host, port=8443 if args.https else 8080, ssl_context=tls, debug=False)


if __name__ == "__main__":
    main()
