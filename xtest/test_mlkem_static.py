"""Pure ML-KEM-1024 roundtrip against the main KAS's static ``mlkem:1024`` key.

Unlike ``test_pqc.py::test_mlkem_1024_roundtrip``, which needs a key-management
KAS (km1) and an SDK that autoconfigures attribute key grants, this test wraps
straight to the key the KAS serves from its own keyring
(``/kas/v2/kas_public_key?algorithm=mlkem:1024``) and needs no policy
configuration. The encrypt SDK opts in with the narrow ``mlkem1024-wrap``
feature (XT_WITH_MLKEM=true).
"""

import base64
import filecmp
from pathlib import Path

import pytest

import tdfs
from audit_logs import AuditLogAsserter
from fixtures.encryption import EncryptFactory

# FIPS 203: ML-KEM-1024 ciphertext. The key access object's wrappedKey is a
# larger envelope around it.
MLKEM1024_CIPHERTEXT_SIZE = 1568
SESSION_KEY_ALGORITHM = "mlkem:1024"


@pytest.mark.stage1
def test_mlkem_1024_static_key_roundtrip(
    encrypt_sdk: tdfs.SDK,
    decrypt_sdk: tdfs.SDK,
    pt_file: Path,
    in_focus: set[tdfs.SDK],
    encrypted_tdf: EncryptFactory,
    audit_logs: AuditLogAsserter,
):
    if not in_focus & {encrypt_sdk, decrypt_sdk}:
        pytest.skip("Not in focus")
    pfs = tdfs.get_platform_features()
    pfs.skip_if_unsupported("mlkem1024-static-key")
    encrypt_sdk.skip_if_unsupported("mlkem1024-wrap")
    # An mlkem-wrapped object is only rewrapped to an ML-KEM-1024 session key.
    # The Swift SDK does that on its own; go selects it with
    # --session-key-algorithm.
    if decrypt_sdk.sdk == "swift":
        decrypt_sdk.skip_if_unsupported("mlkem1024-wrap")
    else:
        pfs.skip_if_unsupported("session-key-mlkem")
        decrypt_sdk.skip_if_unsupported("session-key-mlkem")
    tdfs.skip_connectrpc_skew(encrypt_sdk, decrypt_sdk, pfs)
    tdfs.skip_hexless_skew(encrypt_sdk, decrypt_sdk)

    ct_file = encrypted_tdf(
        encrypt_sdk,
        target_mode=tdfs.select_target_version(encrypt_sdk, decrypt_sdk),
        mlkem=True,
    )

    manifest = tdfs.manifest(ct_file)
    assert len(manifest.encryptionInformation.keyAccess) == 1
    kao = manifest.encryptionInformation.keyAccess[0]
    assert kao.type == "mlkem-wrapped"
    assert kao.ephemeralPublicKey is None
    assert kao.kid
    wrapped_len = len(base64.b64decode(kao.wrappedKey))
    assert wrapped_len > MLKEM1024_CIPHERTEXT_SIZE, (
        f"wrappedKey should exceed the raw ML-KEM-1024 ciphertext "
        f"({MLKEM1024_CIPHERTEXT_SIZE}), got {wrapped_len}"
    )
    policy_uuid = manifest.encryptionInformation.policy_object.uuid

    rt_file = encrypted_tdf.rt_file(ct_file, decrypt_sdk)
    mark = audit_logs.mark("before_mlkem_decrypt")
    decrypt_sdk.decrypt(
        ct_file, rt_file, "tdf", session_key_algorithm=SESSION_KEY_ALGORITHM
    )
    assert filecmp.cmp(pt_file, rt_file, shallow=False)

    # Match on the platform's own record of the rewrap, not on the client's
    # report: the KAO key and the ML-KEM session key the KAS parsed.
    if "audit-session-key-type" in pfs.features:
        audit_logs.assert_rewrap_success(
            policy_uuid=policy_uuid,
            key_id=kao.kid,
            session_key_type=SESSION_KEY_ALGORITHM,
            since_mark=mark,
        )
    else:
        audit_logs.assert_rewrap_success(
            policy_uuid=policy_uuid, key_id=kao.kid, since_mark=mark
        )
