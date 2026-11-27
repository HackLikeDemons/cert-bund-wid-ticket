from wid_ticket.config import Settings


def offline_settings(**overrides):
    """Settings ohne externe Anreicherung – Tests laden nie echte Feeds."""

    values = {
        "kev_url": "",
        "epss_url": "",
        "cve_api_url": "",
        "tenable_cve_url": "https://tenable.example.org/tsc/search/cve/",
    }
    values.update(overrides)
    return Settings(**values)
