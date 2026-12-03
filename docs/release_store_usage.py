#!/usr/bin/env python3
# ruff: noqa: E402, S101  # runnable checkout example: path bootstrap + assertions
"""End-to-end usage example for ``securesystemslib.storage.ReleaseStore``.

This script walks through the complete review-and-promotion workflow using the
Ed25519 PEM test keys shipped with the repository:

* ``tests/data/pems/ed25519_private.pem`` (signer, kept on the approval side)
* ``tests/data/pems/ed25519_public.pem``  (trusted key given to the store)

Run it from the repository root with::

    python docs/release_store_usage.py

The script uses a temporary directory as the store root and prints the key
steps. It also demonstrates the core safety property: a promotion approval
for a superseded pending version (a "late approval" after a re-upload) is
rejected.
"""

from __future__ import annotations

import hashlib
import io
import sys
import tempfile
from pathlib import Path

# Allow running directly from a checkout without installing the package.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives.serialization import load_pem_public_key

import securesystemslib.hash as sslib_hash
from securesystemslib.exceptions import StorageError
from securesystemslib.signer import CryptoSigner, SSlibKey
from securesystemslib.storage import ReleaseStore

PEMS_DIR = REPO_ROOT / "tests" / "data" / "pems"
SCOPE = "example-scope"
NAME = "app-release.bin"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    # --- 1. Load the trusted public key and the existing Signer -------------
    public_key = SSlibKey.from_crypto(
        load_pem_public_key((PEMS_DIR / "ed25519_public.pem").read_bytes())
    )
    signer = CryptoSigner.from_priv_key_uri(
        f"file2:{PEMS_DIR / 'ed25519_private.pem'}", public_key
    )
    print(f"Loaded Ed25519 signer with keyid {public_key.keyid}")

    # --- 2. Open (or create) the local release store ------------------------
    store_root = Path(tempfile.mkdtemp(prefix="release-store-example-"))
    store = ReleaseStore(store_root, SCOPE, [public_key])
    print(f"ReleaseStore root: {store_root} (scope={SCOPE!r})")

    # --- 3. Stage the first review version ---------------------------------
    version_one = b"artifact version one - awaiting review\n" * 32
    token_one = store.stage(NAME, io.BytesIO(version_one))
    print(f"Staged {NAME} v1, token={token_one}")
    print(f"Current in-use revision (before any promotion): {store.revision(NAME)}")

    # The reviewer reads the exact pending bytes through the token.
    with store.preview(NAME, token_one) as review_stream:
        pending_digest = sslib_hash.digest_fileobject(review_stream).hexdigest()
    assert pending_digest == sha256_hex(version_one)
    print(f"Pending SHA-256: {pending_digest}")

    # --- 4. The approver signs the dedicated five-field statement ----------
    expected = store.revision(NAME)  # 0 for the first release
    approval_one = signer.sign_promotion(
        SCOPE, NAME, token_one, expected, pending_digest
    )
    print(f"Signed promotion approval (keyid={approval_one.keyid})")

    # --- 5. A new version is uploaded while the approval is in flight ------
    version_two = b"artifact version two - uploaded after review\n" * 32
    token_two = store.stage(NAME, io.BytesIO(version_two))
    print(f"Staged {NAME} v2, token={token_two} (v1 pending replaced)")

    # The late approval for v1 must not release the new bytes.
    try:
        store.promote(NAME, token_one, expected, approval_one)
    except StorageError as error:
        print(f"Late v1 approval rejected as expected: {error}")
    else:  # pragma: no cover - the example must never reach here
        raise RuntimeError("late approval was incorrectly accepted")

    # --- 6. Approve the current pending version and promote ----------------
    digest_two = sha256_hex(version_two)
    approval_two = signer.sign_promotion(SCOPE, NAME, token_two, expected, digest_two)
    new_revision = store.promote(NAME, token_two, expected, approval_two)
    print(f"Promoted {NAME}: new revision {new_revision}")

    # --- 7. Read the released version, including revision-pinned hashes ----
    with store.get(NAME) as released:
        assert released.read() == version_two
    current_digest = sslib_hash.digest_filename(NAME, storage_backend=store)
    assert current_digest.hexdigest() == digest_two
    pinned_digest = sslib_hash.digest_filename(
        NAME, storage_backend=store, revision=new_revision
    )
    assert pinned_digest.hexdigest() == digest_two
    print("get() and hash.digest_filename() read the current revision correctly")

    # --- 8. Reopen the root with a fresh store instance --------------------
    reopened = ReleaseStore(store_root, SCOPE, [public_key])
    assert reopened.revision(NAME) == new_revision
    with reopened.get(NAME, revision=new_revision) as pinned:
        assert pinned.read() == version_two
    print("Reopened store sees the committed revision and pinned bytes")

    print("\nReleaseStore usage example completed successfully.")


if __name__ == "__main__":
    main()
