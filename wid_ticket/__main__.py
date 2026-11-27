"""Lokaler Entwicklungsserver: ``python -m wid_ticket``."""

import os

from . import create_app

if __name__ == "__main__":
    create_app().run(
        host=os.environ.get("WID_HOST", "127.0.0.1"),
        port=int(os.environ.get("WID_PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )
