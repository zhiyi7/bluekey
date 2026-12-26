"""Serve the SteadKey manager on localhost."""

from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path


if __name__ == "__main__":
    handler = partial(SimpleHTTPRequestHandler, directory=Path(__file__).resolve().parent)
    HTTPServer(("127.0.0.1", 8766), handler).serve_forever()
