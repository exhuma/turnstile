"""
Which certificate authorities the server trusts for its own requests.
"""

import os
import ssl
from collections.abc import Iterable
from pathlib import Path

import certifi


def trust(extra: Iterable[Path] = ()) -> ssl.SSLContext:
    """
    Return a context that trusts the usual authorities and those in *extra*.

    Each path is a PEM file, or a folder with ``.pem`` and ``.crt`` files.
    ``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` replace the usual authorities, as
    in other programs. Raise ValueError if a path has no certificate.
    """
    file = os.environ.get("SSL_CERT_FILE")
    folder = os.environ.get("SSL_CERT_DIR")
    if not file and not folder:
        file = certifi.where()
    context = ssl.create_default_context(
        cafile=file or None, capath=None if file else folder
    )
    for path in extra:
        for found in _files(path):
            try:
                context.load_verify_locations(cafile=found)
            except OSError as error:  # also the base class of SSLError
                raise ValueError(
                    f"{found} can't be read as a PEM certificate"
                ) from error
    return context


def _files(path: Path) -> list[Path]:
    if not path.is_dir():
        return [path]
    found = sorted(
        file for file in path.iterdir() if file.suffix in {".pem", ".crt"}
    )
    if not found:
        raise ValueError(f"{path} contains no .pem or .crt file")
    return found
