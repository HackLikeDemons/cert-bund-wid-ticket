"""HTTP-Routen."""

from flask import Blueprint, current_app, jsonify, render_template, request

from . import __version__
from .csaf import CsafError, build_csaf_url, fetch_csaf, parse_advisory
from .ticket import build_summary, render_ticket

bp = Blueprint("main", __name__)

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


@bp.after_app_request
def set_security_headers(response):
    response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@bp.route("/")
def home():
    return render_template("index.html", version=__version__)


@bp.route("/about")
def about():
    return render_template("about.html", version=__version__)


@bp.route("/healthz")
def healthz():
    return {"status": "ok", "version": __version__}


@bp.route("/generate", methods=["POST"])
def generate():
    settings = current_app.config["SETTINGS"]
    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        payload = {}

    wid_url = str(payload.get("widUrl", "")).strip()

    try:
        csaf_url = build_csaf_url(wid_url)
        advisory = parse_advisory(fetch_csaf(csaf_url, settings.http_timeout))
        enrichment = current_app.config["ENRICHER"].enrich(advisory.cves)
        ticket = render_ticket(
            advisory,
            wid_url,
            settings.tenable_cve_url,
            enrichment,
            max_cves=settings.ticket_max_cves,
            max_references=settings.ticket_max_references,
        )

    except CsafError as error:
        if error.__cause__ is not None:
            current_app.logger.warning("%s (%s)", error, error.__cause__)

        return jsonify(success=False, error=str(error)), error.status_code

    except Exception:
        current_app.logger.exception("Unerwarteter Fehler bei der Ticketgenerierung")

        return jsonify(
            success=False,
            error="Bei der Verarbeitung ist ein unerwarteter Fehler aufgetreten.",
        ), 500

    return jsonify(
        success=True,
        ticket=ticket,
        csafUrl=csaf_url,
        summary=build_summary(advisory, enrichment),
        referenceCount=len(advisory.references),
        cveCount=len(advisory.cves),
    )
