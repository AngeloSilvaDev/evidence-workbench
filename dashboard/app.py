"""Local dashboard for SSH logs and offline network inventories."""

import argparse
from getpass import getpass
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path

from flask import Flask, abort, redirect, render_template, request, send_file, url_for

from itsdangerous import BadData, URLSafeTimedSerializer

from dashboard.store import PAGE_SIZE, ReportStore
from evidence_files import parse_nmap_document
from scan_analysis import RISK_ORDER, build_scan_result
from operator_access import OperatorAccess, local_requests
from ssh_analysis import ssh_local_analysis

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PORT = 5001
MAX_UPLOAD = 8 * 1024 * 1024
ALLOWED_EXTENSIONS = {".log", ".txt", ".journal", ".xml"}


def create_app(*, credential, database, port=DEFAULT_PORT):
    app = Flask(
        __name__,
        template_folder=str(ROOT / "templates"),
        static_folder=str(ROOT / "dashboard" / "static"),
    )
    app.config.update(MAX_CONTENT_LENGTH=MAX_UPLOAD + 64 * 1024, MAX_FORM_PARTS=10)
    access = OperatorAccess(app, credential=credential, cookie_name="cyberai_ssh_dashboard")
    store = ReportStore(Path(database))
    confirmation = URLSafeTimedSerializer(app.secret_key, salt="cyberai-report-delete")
    app.wsgi_app = local_requests(app.wsgi_app, port)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    def require_session():
        grant = access.current_grant()
        if not grant:
            abort(401)
        return sha256(grant.encode()).hexdigest()[:24]

    def render_dashboard(*, report=None, error=None, status=200):
        delete_confirmation = None
        if report:
            delete_confirmation = confirmation.dumps([require_session(), report["id"]])
        pages = request.args.getlist("page") or ["1"]
        value = pages[0]
        if len(pages) != 1 or not (1 <= len(value) <= 7 and value.isascii() and value.isdecimal()):
            abort(400)
        page = int(value)
        if not 1 <= page <= 1_000_000:
            abort(400)
        query = request.args.get("q", "")
        severity = request.args.get("severity", "")
        if (any(len(request.args.getlist(key)) > 1 for key in ("q", "severity"))
                or len(query) > 160 or any(ord(ch) < 32 for ch in query)
                or (severity and severity not in RISK_ORDER)):
            abort(400)
        query = query.strip()
        history = store.recent(page, query=query, severity=severity)
        filters = {"q": query or None, "severity": severity or None}
        return render_template(
            "ssh_dashboard.html", history=history[:PAGE_SIZE], page=page,
            has_next=len(history) > PAGE_SIZE, report=report, filters=filters,
            severities=RISK_ORDER, page_size=PAGE_SIZE,
            error=error, delete_confirmation=delete_confirmation,
        ), status

    @app.errorhandler(401)
    def login_required(_error):
        return redirect(url_for("operator_login"))

    @app.errorhandler(413)
    def too_large(_error):
        require_session()
        return render_dashboard(error="O limite é de 8 MiB por arquivo.", status=413)

    @app.get("/")
    def index():
        require_session()
        return render_dashboard()

    @app.post("/analyze")
    def analyze():
        actor = require_session()
        access.require_form_origin()
        upload = request.files.get("file")
        if not upload or not upload.filename:
            return render_dashboard(error="Selecione um arquivo.", status=400)
        filename = Path(upload.filename.replace(chr(92), "/")).name
        suffix = Path(filename).suffix.lower()
        if suffix not in ALLOWED_EXTENSIONS:
            return render_dashboard(error="Selecione um log UTF-8 ou inventário Nmap XML.", status=400)
        content = upload.stream.read(MAX_UPLOAD + 1)
        if len(content) > MAX_UPLOAD:
            abort(413)
        if suffix == ".xml":
            scope = "offline_inventory"
            try:
                body, severity, alert_count = inventory_report(content)
            except (ValueError, SyntaxError):
                store.audit(actor, "analyze", scope, "operator_submission", "invalid_input")
                return render_dashboard(error="Inventário XML inválido.", status=400)
        else:
            scope = "local_ssh_log"
            try:
                raw = content.decode("utf-8-sig")
                if not raw.strip() or chr(0) in raw:
                    raise ValueError("Log vazio ou inválido")
            except ValueError:
                store.audit(actor, "analyze", scope, "operator_submission", "invalid_input")
                return render_dashboard(error="Selecione um log em texto UTF-8.", status=400)
            body, severity, summary = ssh_local_analysis(raw)
            alert_count = summary["alert_count"]
        parser = "nmap-xml/2" if suffix == ".xml" else "openssh/2"
        report_id = store.save(
            filename[:160], severity, alert_count, body, actor=actor, scope=scope,
            provenance=(sha256(content).hexdigest(), len(content), parser),
        )
        return redirect(url_for("show_report", report_id=report_id), code=303)

    @app.get("/reports/<uuid:report_id>")
    def show_report(report_id):
        require_session()
        report = store.get(str(report_id))
        if report is None:
            abort(404)
        return render_dashboard(report=report)

    @app.get("/reports/<uuid:report_id>/download")
    def download_report(report_id):
        actor = require_session()
        report = store.get(str(report_id))
        if report is None:
            abort(404)
        store.audit(actor, "download", "report", "authenticated_request", "completed", str(report_id))
        provenance = ""
        if report["source_sha256"]:
            provenance = (
                f"- SHA-256 do arquivo original: `{report['source_sha256']}`\n"
                f"- Tamanho original: {report['source_size']} bytes\n"
                f"- Analisador: {report['parser']}\n"
            )
        body = ("# Cyber AI Assistant · Relatório\n\n"
                f"- Data UTC: {report['created_at']}\n"
                f"- Severidade: {report['severity']}\n{provenance}\n{report['body']}\n")
        return send_file(BytesIO(body.encode("utf-8")), mimetype="text/markdown", as_attachment=True,
                         download_name=f"ssh-{report_id.hex}.md")

    @app.post("/reports/<uuid:report_id>/delete")
    def delete_report(report_id):
        actor = require_session()
        access.require_form_origin()
        target = str(report_id)
        try:
            approved = confirmation.loads(request.form.get("confirmation", ""), max_age=300)
        except BadData:
            approved = None
        if approved != [actor, target]:
            store.audit(actor, "delete", "report", "missing_or_invalid", "denied", target)
            abort(403)
        if not store.delete(target, actor=actor):
            abort(404)
        return redirect(url_for("index"), code=303)

    @app.get("/example")
    def example():
        require_session()
        return send_file(ROOT / "examples" / "ssh-demo.log", as_attachment=True)

    @app.post("/logout")
    def logout():
        grant = access.revoke()
        if grant:
            actor = sha256(grant.encode()).hexdigest()[:24]
            store.audit(actor, "logout", "session", "operator_submission", "completed")
        return redirect(url_for("operator_login"), code=303)

    return app


def inventory_report(content):
    result = build_scan_result(parse_nmap_document(content))
    lines = ["## Inventário importado", f"- Risco estimado: {result['risk']}",
             f"- Hosts observados: {len(result['scan']['hosts'])}",
             "- A análise usa apenas o XML fornecido."]
    for finding in result["findings"]:
        lines.append(
            f"- {finding['host']} · {finding['protocol']}/{finding['port']}"
            f" · {finding['service']} · {finding['risk']} · {finding['rationale']}"
        )
    count = sum(finding["risk"] != "INFO" for finding in result["findings"])
    return "\n".join(lines), result["risk"], count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="porta local do painel")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("inicie com uma conta sem privilégios de root")
    os.umask(0o077)
    if not 1024 <= args.port <= 65535:
        parser.error("a porta precisa estar entre 1024 e 65535")
    credential = os.environ.pop("APP_TOKEN", "") or getpass("Credencial local (32 caracteres ou mais): ")
    if len(credential) < 32:
        parser.error("a credencial precisa ter pelo menos 32 caracteres")
    data_directory = Path(os.environ.get("CYBERAI_SSH_DATA_DIR", ROOT / "data" / "defensive")).expanduser()
    app = create_app(credential=credential, database=data_directory / "reports.sqlite3", port=args.port)
    app.run(host="127.0.0.1", port=args.port, debug=False, threaded=False)


if __name__ == "__main__":
    main()
