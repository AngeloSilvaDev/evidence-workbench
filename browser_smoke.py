"""Run a loopback-only Playwright acceptance check with a disposable database."""
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server
from werkzeug.wrappers import Response

from dashboard.app import ROOT, create_app
from dashboard.store import ReportStore


def run():
    with TemporaryDirectory() as directory, make_server("127.0.0.1", 0, Response(status=503)) as server:
        database = Path(directory) / "smoke.sqlite3"
        credential = secrets.token_urlsafe(40)
        server.app = create_app(credential=credential, database=database, port=server.server_port)
        store = ReportStore(database)
        with store.connect() as db:
            db.executemany(
                "INSERT INTO reports VALUES (?, ?, '2026-01-01', 'INFO', 0, '')",
                [(str(uuid4()), f"history-{i}.log") for i in range(101)],
            )
        db.close()
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                page = browser.new_page()
                page.set_default_timeout(6000)
                page.goto(f"http://127.0.0.1:{server.server_port}/")
                page.get_by_label("Credencial do operador").fill(credential)
                page.get_by_role("button", name="Entrar").click()
                page.locator("#file").set_input_files(ROOT / "examples" / "ssh-demo.log")
                page.get_by_role("button", name="Analisar arquivo").click()
                expect(page.locator("#report-title")).to_have_text("ssh-demo.log")
                with page.expect_download() as downloaded:
                    page.get_by_text("Baixar Markdown").click()
                assert "SHA-256" in downloaded.value.path().read_text(encoding="utf-8")
                page.get_by_label("Nome do arquivo").fill("history-")
                page.locator("#level").select_option("INFO")
                page.get_by_role("button", name="Filtrar").click()
                page.get_by_text("Próxima página").click()
                expect(page.get_by_role("link", name="history-0.log", exact=True)).to_be_visible()
                page.set_viewport_size({"width": 375, "height": 812})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.get_by_text("Limpar filtros").click()
                page.get_by_role("button", name="Encerrar sessão").click()
                expect(page.get_by_label("Credencial do operador")).to_be_visible()
                browser.close()
        finally:
            server.shutdown()
            worker.join(timeout=5)


if __name__ == "__main__":
    run()
