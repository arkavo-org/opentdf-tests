import json
from pathlib import Path

import jsonschema
import pytest

pytestmark = pytest.mark.no_audit_logs

METHOD = json.loads(Path(__file__).with_name("manifest.schema.json").read_text())[
    "properties"
]["encryptionInformation"]["properties"]["method"]


@pytest.mark.parametrize(
    ("iv", "valid"),
    [
        ("D6s7cSgFXzhVkran", True),  # opentdf/spec method.md: 12 bytes
        ("", True),  # go: each segment carries its own IV
        (None, True),  # java leaves it out
        ("HqcUFOb1WkvCh/76RfZgXv8OD3+JYsyu", False),  # 24 bytes: opentdf-rs#133
        ("D6s7cSgFXzhVkg==", False),  # 10 bytes
    ],
)
def test_method_iv(iv: str | None, valid: bool):
    method = {"algorithm": "AES-256-GCM", "isStreamable": True}
    if iv is not None:
        method["iv"] = iv
    assert jsonschema.Draft202012Validator(METHOD).is_valid(method) is valid
