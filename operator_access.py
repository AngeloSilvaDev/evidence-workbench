"""Access controls for the single-operator, loopback-only dashboard."""

from collections import deque
from datetime import timedelta
from functools import wraps
import logging
from math import ceil
import os
import secrets
from time import monotonic

from flask import abort, jsonify, redirect, render_template, request, session, url_for

PANEL_PORT = 5000
PANEL_HOSTS = {f"127.0.0.1:{PANEL_PORT}", f"localhost:{PANEL_PORT}"}
PANEL_ORIGINS = [f"http://{host}" for host in sorted(PANEL_HOSTS)]
SESSION_TTL = timedelta(hours=8)
LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 60


def local_requests(wsgi_app, port=PANEL_PORT):
    """Apply the same loopback and origin checks to Flask and Engine.IO."""
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def guarded(environ, start_response):
        host = environ.get("HTTP_HOST")
        origin = environ.get("HTTP_ORIGIN")
        if (
            environ.get("REMOTE_ADDR") not in {"127.0.0.1", "::1"}
            or host not in allowed_hosts
            or (origin is not None and origin != f"http://{host}")
        ):
            body = b"Forbidden"
            start_response(
                "403 Forbidden",
                [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))],
            )
            return [body]
        return wsgi_app(environ, start_response)
    return guarded


class OperatorAccess:
    def __init__(self, app, credential=None, cookie_name="cyberai_operator"):
        self.token = os.environ.pop("APP_TOKEN", "") if credential is None else credential
        if len(self.token) < 32:
            raise RuntimeError("Defina APP_TOKEN com pelo menos 32 caracteres.")
        self.grants = {}
        self.failures = deque()
        self.logger = app.logger
        self.logger.setLevel(logging.INFO)

        app.config.update(
            SECRET_KEY=secrets.token_hex(32),
            SESSION_COOKIE_NAME=cookie_name,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Strict",
            PERMANENT_SESSION_LIFETIME=SESSION_TTL,
            SESSION_REFRESH_EACH_REQUEST=False,
        )
        app.add_url_rule("/login", "operator_login", self.login, methods=["GET", "POST"])
        app.after_request(self.response_headers)

    def matches_token(self, token):
        return secrets.compare_digest(token.encode("utf-8"), self.token.encode("utf-8"))

    def check_credential(self, token):
        now = monotonic()
        while self.failures and self.failures[0] <= now - LOGIN_WINDOW_SECONDS:
            self.failures.popleft()
        if len(self.failures) >= LOGIN_ATTEMPTS:
            return False, ceil(self.failures[0] + LOGIN_WINDOW_SECONDS - now)
        if self.matches_token(token):
            return True, 0
        self.failures.append(now)
        self.logger.warning("Credencial do operador recusada (%s).", request.endpoint)
        return False, 0

    def current_grant(self):
        grant = session.get("operator_grant")
        if self.grant_remaining(grant) <= 0:
            return None
        return grant

    def grant_remaining(self, grant):
        return self.grants.get(grant, 0) - monotonic()

    def require(self, handler):
        @wraps(handler)
        def checked(*args, **kwargs):
            if self.current_grant():
                if request.method not in {"GET", "HEAD", "OPTIONS"}:
                    self.require_form_origin()
                return handler(*args, **kwargs)
            scheme, _, token = request.headers.get("Authorization", "").partition(" ")
            if scheme == "Bearer":
                valid, wait = self.check_credential(token)
                if wait:
                    return jsonify(error="Muitas tentativas. Tente novamente em instantes."), 429, {"Retry-After": str(wait)}
                if valid:
                    return handler(*args, **kwargs)
            return jsonify(error="Sessão de operador necessária."), 401
        return checked

    def login(self):
        if request.method == "GET":
            if self.current_grant():
                return redirect(url_for("index"))
            return render_template("login.html")
        self.require_form_origin()
        valid, wait = self.check_credential(request.form.get("token", ""))
        if wait:
            message = f"Muitas tentativas. Tente novamente em {wait} s."
            return render_template("login.html", error=message), 429, {"Retry-After": str(wait)}
        if not valid:
            return render_template("login.html", error="Credencial inválida."), 401
        if self.current_grant():
            return redirect(url_for("index"), code=303)
        now = monotonic()
        self.grants = {grant: expiry for grant, expiry in self.grants.items() if expiry > now}
        session.clear()
        session.permanent = True
        grant = secrets.token_urlsafe(32)
        self.grants[grant] = now + SESSION_TTL.total_seconds()
        session["operator_grant"] = grant
        self.logger.info("Sessão do operador iniciada.")
        return redirect(url_for("index"), code=303)

    @staticmethod
    def require_form_origin():
        if request.headers.get("Origin") != f"http://{request.host}":
            abort(403)

    def revoke(self):
        self.require_form_origin()
        grant = session.pop("operator_grant", None)
        if self.grants.pop(grant, None) is not None:
            self.logger.info("Sessão do operador encerrada.")
        session.clear()
        return grant

    @staticmethod
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response
