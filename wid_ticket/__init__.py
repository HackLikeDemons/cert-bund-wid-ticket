"""WID Ticket Generator: erstellt Vulnerability-Tickets aus CERT-Bund-WID-Meldungen."""

__version__ = "0.11.0"


def create_app(settings=None, kev_catalog=None, enricher=None):
    """App-Fabrik. ``enricher`` bzw. ``kev_catalog`` ersetzen in Tests die
    externen Quellen."""

    from flask import Flask

    from .config import Settings
    from .enrichment import CveRecordClient, Enricher, EpssClient
    from .kev import KevCatalog
    from .web import bp

    settings = settings or Settings.from_env()

    if enricher is None:
        if kev_catalog is None and settings.kev_url:
            kev_catalog = KevCatalog(settings.kev_url, ttl=settings.kev_ttl_hours * 3600)

        enricher = Enricher(
            kev=kev_catalog,
            epss=(
                EpssClient(settings.epss_url, timeout=settings.enrichment_timeout)
                if settings.epss_url
                else None
            ),
            cve_records=(
                CveRecordClient(
                    settings.cve_api_url,
                    timeout=settings.enrichment_timeout,
                    max_cves=settings.cve_lookup_max,
                )
                if settings.cve_api_url
                else None
            ),
        )

    app = Flask(__name__)
    app.config["SETTINGS"] = settings
    app.config["ENRICHER"] = enricher
    app.config["JSON_AS_ASCII"] = False
    app.register_blueprint(bp)

    return app
