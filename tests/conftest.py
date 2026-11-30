"""Reading report.html as the browser ends up showing it: its deferred tabs and panes are inert, compressed
text (html.py _deferred) until opened."""

import base64
import gzip
import re

import pytest

DEFERRED = re.compile(r'<script type="application/x-gzip-base64"(?: data-pane="([\w-]+)")?>(.*?)</script>')


def _inflate(text: str) -> str:
    return gzip.decompress(base64.b64decode(text)).decode("utf-8")


@pytest.fixture
def deferred_parts():
    """Tabs and panes carried as inert text, at any depth: key -> its HTML (port-detail rows have no key)."""

    def parts(doc: str) -> dict[str, str]:
        out, todo = {}, [doc]
        while todo:
            for k, v in DEFERRED.findall(todo.pop()):
                if k:
                    out[k] = _inflate(v)
                    todo.append(out[k])
        return out

    return parts


@pytest.fixture
def as_built():
    """The report with every deferred tab, pane and port-detail row built in place."""

    def built(doc: str) -> str:
        while (new := DEFERRED.sub(lambda m: _inflate(m[2]), doc)) != doc:
            doc = new
        return doc

    return built
