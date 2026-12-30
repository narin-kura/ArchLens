"""The report names an upload after the user's file, never after the server's temp folder."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from web.app import app  # noqa: E402

TF = b'resource "aws_s3_bucket" "assets" {\n  bucket = "assets"\n  acl    = "public-read"\n}\n'
SERVICE = b"apiVersion: v1\nkind: Service\nmetadata: {name: web}\nspec: {ports: [{port: 80}]}\n"


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    "filename, content, expected",
    [
        ("main.tf", TF, "main.tf"),
        ("service.yaml", SERVICE, "service.yaml"),
        # Files at the top of the archive: there is no folder to name it after.
        ("infra.zip", _zip({"main.tf": TF, "extra.tf": b""}), "infra.zip"),
        # One top-level folder: that is the user's own name for it.
        ("infra.zip", _zip({"network/main.tf": TF}), "network"),
        # The user's own folder may share the name of the extraction folder.
        ("infra.zip", _zip({"upload/main.tf": TF}), "upload"),
    ],
)
def test_report_uses_the_uploaded_name(filename, content, expected):
    resp = TestClient(app).post("/analyze", files={"file": (filename, content)})
    assert resp.status_code == 200, resp.text
    assert resp.json()["architecture"] == expected
