"""The judge's HTTP surface. One endpoint does the work; the rest is inspection.

    POST /webhook            one signed delivery from the workflow
    GET  /healthz            liveness, for docker and for you
    GET  /runs/{sha}         what happened to that commit
    GET  /runs/{sha}/report  the full report.json

The webhook is the only endpoint that is always open, and it refuses anything
that is not signed with the shared secret.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from . import __version__
from .config import Config
from .payload import DeliveryError, parse_delivery
from .runner import utc_now
from .security import SIGNATURE_HEADER, verify
from .store import RunStore
from .worker import JudgeWorker

log = logging.getLogger("judge")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def create_app(config: Config | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI):
        settings = config or Config.from_env()
        store = RunStore(settings.db_path())
        worker = JudgeWorker(settings, store)
        application.state.config = settings
        application.state.store = store
        application.state.worker = worker
        worker.start()
        log.info(
            "judge %s ready: repos=%s check=%s runtime=%s data=%s holdout=%s",
            __version__,
            ",".join(settings.allowed_repos),
            settings.check_name,
            settings.runtime,
            settings.data_dir,
            settings.holdout_dir,
        )
        try:
            yield
        finally:
            worker.stop()
            store.close()

    application = FastAPI(
        title="dark-factory external judge",
        version=__version__,
        description="Pulls the image GitHub built, runs the private suite, posts the check.",
        lifespan=lifespan,
    )

    @application.get("/healthz")
    def healthz(request: Request) -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "check": request.app.state.config.check_name,
        }

    @application.post("/webhook")
    async def webhook(request: Request) -> Response:
        settings: Config = request.app.state.config
        body = await request.body()
        ok, reason = verify(settings.hmac_secret, body, request.headers.get(SIGNATURE_HEADER))
        if not ok:
            log.warning("refused a delivery: %s", reason)
            return JSONResponse({"error": "signature refused", "reason": reason}, status_code=401)
        try:
            delivery = parse_delivery(settings, body)
        except DeliveryError as exc:
            log.warning("refused a delivery: %s", exc)
            return JSONResponse({"error": "delivery refused", "reason": str(exc)}, status_code=400)

        record, created = request.app.state.store.claim(delivery, utc_now())
        if not created:
            log.info("duplicate delivery for %s@%s: %s", delivery.repo, delivery.sha, record.status)
            return JSONResponse(
                {
                    "sha": record.sha,
                    "status": record.status,
                    "conclusion": record.conclusion,
                    "reason": record.reason,
                    "report_dir": record.report_dir,
                    "duplicate": True,
                },
                status_code=200,
            )
        request.app.state.worker.enqueue(delivery)
        log.info("accepted %s@%s", delivery.repo, delivery.sha)
        return JSONResponse(
            {"sha": delivery.sha, "status": "queued", "duplicate": False},
            status_code=202,
        )

    def require_admin(request: Request) -> None:
        settings: Config = request.app.state.config
        if not settings.admin_token:
            return
        header = request.headers.get("authorization", "")
        if header.removeprefix("Bearer ").strip() != settings.admin_token:
            raise HTTPException(status_code=401, detail="admin token required")

    @application.get("/runs/{sha}")
    def get_run(sha: str, request: Request) -> dict:
        require_admin(request)
        record = request.app.state.store.get(sha)
        if record is None:
            raise HTTPException(status_code=404, detail="no run for that sha")
        return record.as_json()

    @application.get("/runs/{sha}/report")
    def get_report(sha: str, request: Request) -> Response:
        require_admin(request)
        record = request.app.state.store.get(sha)
        if record is None or not record.report_dir:
            raise HTTPException(status_code=404, detail="no report for that sha")
        path = Path(record.report_dir) / "report.json"
        if not path.exists():
            raise HTTPException(status_code=404, detail="report file is gone")
        return Response(path.read_text("utf-8"), media_type="application/json")

    return application


app = create_app()
