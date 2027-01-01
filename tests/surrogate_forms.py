"""Give a form a lone surrogate, on any Starlette.

Before 1.11 a multipart form could name utf-7 and decode to one. Newer
Starlette ignores the form's charset, so nothing on the wire gets there. The
app's guards stay for the older versions pyproject.toml allows, so tests send a
marker and swap it for a surrogate after the parser.
"""

from __future__ import annotations

from starlette.datastructures import FormData
from starlette.formparsers import MultiPartParser

#: A private-use character, which no test sends for any other reason.
MARK = "\ue000"
BAD = MARK.encode()


def surrogates_arrive(monkeypatch):
    """Turn ``MARK`` into U+D800 in every multipart field value and file name."""
    real = MultiPartParser.parse

    async def parse(self):
        items = []
        for key, value in (await real(self)).multi_items():
            if isinstance(value, str):
                value = value.replace(MARK, "\ud800")
            else:
                value.filename = value.filename.replace(MARK, "\ud800")
            items.append((key, value))
        return FormData(items)

    monkeypatch.setattr(MultiPartParser, "parse", parse)
