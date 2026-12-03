"""
<Program Name>
  test_release_store.py

<Purpose>
  Unit tests for securesystemslib.storage.ReleaseStore and the
  Signer.sign_promotion() promotion approval workflow, including the
  repository Ed25519 PEM test keys, revision pinning, stale-approvals
  (late approval after a re-upload) and multi-process exactly-once
  promotion.
"""

from __future__ import annotations

import hashlib
import io
import multiprocessing as mp
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

import securesystemslib.hash as sslib_hash
from securesystemslib._release import promotion_message
from securesystemslib.exceptions import StorageError
from securesystemslib.signer import CryptoSigner, SSlibKey, sign_promotion
from securesystemslib.storage import ReleaseStore

PEMS_DIR = Path(__file__).resolve().parent / "data" / "pems"
ED25519_PRIVATE_PEM = PEMS_DIR / "ed25519_private.pem"
ED25519_PUBLIC_PEM = PEMS_DIR / "ed25519_public.pem"

try:
    from cryptography.hazmat.primitives.serialization import (
        load_pem_public_key,
    )

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    load_pem_public_key = None  # type: ignore[assignment]
    CRYPTO_AVAILABLE = False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_ed25519_signer() -> tuple[SSlibKey, CryptoSigner]:
    """Load the repository Ed25519 PEM key pair as (public key, Signer)."""
    assert load_pem_public_key is not None  # caller skips when unavailable
    public_key = SSlibKey.from_crypto(
        load_pem_public_key(ED25519_PUBLIC_PEM.read_bytes())
    )
    signer = CryptoSigner.from_priv_key_uri(f"file2:{ED25519_PRIVATE_PEM}", public_key)
    return public_key, signer


def promote_worker(job: dict[str, Any]) -> None:
    """Module-level worker for the multi-process contention test.

    All arguments are bundled in a single mapping to keep the worker
    signature simple and fork/spawn friendly.
    """
    queue = job["queue"]
    try:
        trusted = SSlibKey.from_dict(job["key_dict"]["keyid"], dict(job["key_dict"]))
        store = ReleaseStore(job["root"], job["scope"], [trusted])
        job["barrier"].wait()
        try:
            revision = store.promote(
                job["name"], job["token"], job["expected"], job["sig_dict"]
            )
            queue.put(("ok", revision, os.getpid()))
        except StorageError as error:
            queue.put(("storage-error", str(error), os.getpid()))
    except Exception as error:  # pragma: no cover - reported as failure
        queue.put(("worker-error", repr(error), os.getpid()))


class ReleaseStoreTestBase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="release-store-test-")
        self.root = Path(self.temp_dir) / "store-root"

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def make_store(self, scope: str = "test-scope", keys: list[Any] | None = None):
        if keys is None:
            keys = [self.public_key]
        return ReleaseStore(self.root, scope, keys)


@unittest.skipUnless(CRYPTO_AVAILABLE, "cryptography required for PEM keys")
class TestReleaseStoreWorkflow(ReleaseStoreTestBase):
    @classmethod
    def setUpClass(cls):
        cls.public_key, cls.signer = load_ed25519_signer()

    def test_constructor_creates_root_and_accepts_pem_key_forms(self):
        # Key instance (canonical securesystemslib API).
        store = ReleaseStore(self.root, "scope-a", [self.public_key])
        self.assertEqual(store.root, self.root)
        self.assertEqual(store.scope, "scope-a")
        self.assertEqual(len(store.keys), 1)
        self.assertTrue(self.root.is_dir())

        # PEM string contents, PEM file path and raw hex Ed25519 key.
        pem_text = ED25519_PUBLIC_PEM.read_text()
        raw_hex = self.public_key.keyval["public"]
        for index, key in enumerate((pem_text, str(ED25519_PUBLIC_PEM), raw_hex)):
            alternate_root = Path(self.temp_dir) / f"root-key-form-{index}"
            alternate = ReleaseStore(alternate_root, "scope-a", [key])
            token = alternate.stage("a.txt", io.BytesIO(b"x"))
            digest = sha256_hex(b"x")
            approval = self.signer.sign_promotion("scope-a", "a.txt", token, 0, digest)
            self.assertEqual(alternate.promote("a.txt", token, 0, approval), 1)

    def test_invalid_constructor_arguments_raise_storage_error(self):
        with self.assertRaises(StorageError):
            ReleaseStore(self.root, "", [self.public_key])
        with self.assertRaises(StorageError):
            ReleaseStore(self.root, "non-ascii-é", [self.public_key])
        with self.assertRaises(StorageError):
            ReleaseStore(self.root, "scope", "not-a-key-list")  # type: ignore[arg-type]
        with self.assertRaises(StorageError):
            ReleaseStore(self.root, "scope", [object()])
        # A NUL byte in the root path is a storage parameter / I/O error.
        with self.assertRaises(StorageError):
            ReleaseStore("/nonexistent-root-with-nul\x00", "s", [self.public_key])
        # An existing file used as root is not a directory.
        file_root = Path(self.temp_dir) / "not-a-directory"
        file_root.write_bytes(b"x")
        with self.assertRaises(StorageError):
            ReleaseStore(file_root, "s", [self.public_key])
        # Empty trusted key list is allowed but promotion can never verify.
        empty_store = ReleaseStore(self.root / "empty", "scope", [])
        token = empty_store.stage("a.txt", io.BytesIO(b"x"))
        approval = self.signer.sign_promotion(
            "scope", "a.txt", token, 0, sha256_hex(b"x")
        )
        with self.assertRaises(StorageError):
            empty_store.promote("a.txt", token, 0, approval)

    def test_invalid_artifact_names_raise_storage_error(self):
        store = self.make_store()
        invalid_names = [
            "",
            "/etc/passwd",
            "a/b",
            "..",
            ".hidden",
            "name\x00.txt",
            "with space.txt",
            "-leading-dash",
        ]
        for name in invalid_names:
            with self.subTest(name=name):
                with self.assertRaises(StorageError):
                    store.stage(name, io.BytesIO(b"x"))
                with self.assertRaises(StorageError):
                    store.revision(name)
                with self.assertRaises(StorageError):
                    with store.get(name):
                        pass
                with self.assertRaises(StorageError):
                    with store.preview(name, "token"):
                        pass
                with self.assertRaises(StorageError):
                    store.promote(name, "t", 0, None)  # type: ignore[arg-type]

        # Valid names from the specified grammar are accepted.
        for name in ["a", "A1", "a.b_c-d", "123.tar.gz", "x" * 200]:
            token = store.stage(name, io.BytesIO(b"x"))
            self.assertTrue(token)
            self.assertEqual(store.revision(name), 0)

    def test_stage_preview_revision_and_token_overwrite(self):
        store = self.make_store()
        name = "package.tar.gz"

        self.assertEqual(store.revision(name), 0)

        data_v1 = b"first pending version" * 50
        token_v1 = store.stage(name, io.BytesIO(data_v1))
        self.assertIsInstance(token_v1, str)
        self.assertTrue(token_v1)
        token_v1_again = store.stage(name, io.BytesIO(data_v1))
        self.assertNotEqual(token_v1, token_v1_again)

        # The newest stage is the current pending review.
        with store.preview(name, token_v1_again) as review:
            self.assertEqual(review.read(), data_v1)

        # The overwritten token no longer matches the current pending review.
        with self.assertRaises(StorageError):
            with store.preview(name, token_v1) as review:
                review.read()

        # Unknown / empty tokens are rejected.
        with self.assertRaises(StorageError):
            with store.preview(name, "does-not-exist") as review:
                review.read()
        with self.assertRaises(StorageError):
            with store.preview(name, "") as review:
                review.read()

    def test_empty_artifact_bytes(self):
        store = self.make_store()
        name = "empty.bin"
        token = store.stage(name, io.BytesIO(b""))
        with store.preview(name, token) as review:
            self.assertEqual(review.read(), b"")
        empty_digest = hashlib.sha256(b"").hexdigest()
        approval = self.signer.sign_promotion(
            "test-scope", name, token, 0, empty_digest
        )
        self.assertEqual(store.promote(name, token, 0, approval), 1)
        with store.get(name) as released:
            self.assertEqual(released.read(), b"")
        self.assertEqual(
            sslib_hash.digest_filename(name, storage_backend=store).hexdigest(),
            empty_digest,
        )

    def test_raw_cryptography_public_key_accepted(self):
        assert load_pem_public_key is not None
        crypto_public_key = load_pem_public_key(ED25519_PUBLIC_PEM.read_bytes())
        store = ReleaseStore(
            Path(self.temp_dir) / "raw-crypto-key", "scope-a", [crypto_public_key]
        )
        name = "raw-key.txt"
        data = b"raw cryptography key object"
        token = store.stage(name, io.BytesIO(data))
        approval = self.signer.sign_promotion(
            "scope-a", name, token, 0, sha256_hex(data)
        )
        self.assertEqual(store.promote(name, token, 0, approval), 1)

    def test_full_promotion_workflow_with_repo_ed25519_pem(self):
        store = self.make_store()
        name = "release-artifact.bin"
        data = os.urandom(4096)

        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)
        expected = store.revision(name)
        self.assertEqual(expected, 0)

        approval = self.signer.sign_promotion(
            "test-scope", name, token, expected, digest
        )
        self.assertEqual(approval.keyid, self.public_key.keyid)
        self.assertEqual(len(approval.signature), 128)  # Ed25519 = 64 bytes hex

        new_revision = store.promote(name, token, expected, approval)
        self.assertEqual(new_revision, 1)
        self.assertEqual(store.revision(name), 1)

        with store.get(name) as released:
            self.assertEqual(released.read(), data)

        # hash.digest_filename defaults to the current in-use revision.
        digest_obj = sslib_hash.digest_filename(name, storage_backend=store)
        self.assertEqual(digest_obj.hexdigest(), digest)

        # Explicit revision opens the same (only) revision.
        digest_rev = sslib_hash.digest_filename(name, storage_backend=store, revision=1)
        self.assertEqual(digest_rev.hexdigest(), digest)

    def test_promotion_accepts_signature_dict(self):
        store = self.make_store(keys=[self.public_key])
        name = "dict-approval.txt"
        data = b"dict approval"
        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)

        approval = self.signer.sign_promotion("test-scope", name, token, 0, digest)

        # Passing the JSON-ish dict representation works.
        self.assertEqual(store.promote(name, token, 0, approval.to_dict()), 1)

    def test_module_level_sign_promotion_wrapper(self):
        method_sig = self.signer.sign_promotion(
            "test-scope", "wrap.txt", "tok", 0, "a" * 64
        )
        module_sig = sign_promotion(
            self.signer, "test-scope", "wrap.txt", "tok", 0, "a" * 64
        )
        # Ed25519 signatures are deterministic, so both forms sign the same
        # canonical message and produce an equal Signature.
        self.assertEqual(method_sig, module_sig)
        self.public_key.verify_signature(
            module_sig,
            promotion_message("test-scope", "wrap.txt", "tok", 0, "a" * 64),
        )

    def test_late_approval_after_reupload_is_rejected(self):
        """The headline scenario: approval for review v1 arrives after v2 is
        staged; it must never release the new bytes."""
        store = self.make_store()
        name = "updatable.bin"

        v1 = b"version one" * 100
        token_v1 = store.stage(name, io.BytesIO(v1))
        digest_v1 = sha256_hex(v1)
        approval_v1 = self.signer.sign_promotion(
            "test-scope", name, token_v1, 0, digest_v1
        )

        v2 = b"version two uploaded late" * 100
        token_v2 = store.stage(name, io.BytesIO(v2))
        digest_v2 = sha256_hex(v2)

        # The stale approval (old token, old bytes hash) is rejected even
        # though expected revision 0 still matches the untouched in-use rev.
        with self.assertRaises(StorageError) as ctx:
            store.promote(name, token_v1, 0, approval_v1)
        self.assertIn("Token mismatch", str(ctx.exception))

        # State is unchanged: still revision 0 and v2 is the pending review.
        self.assertEqual(store.revision(name), 0)
        with store.preview(name, token_v2) as review:
            self.assertEqual(review.read(), v2)

        # The correct v2 approval promotes exactly v2.
        approval_v2 = self.signer.sign_promotion(
            "test-scope", name, token_v2, 0, digest_v2
        )
        self.assertEqual(store.promote(name, token_v2, 0, approval_v2), 1)
        with store.get(name) as released:
            self.assertEqual(released.read(), v2)

        # The old approval can never be reused.
        with self.assertRaises(StorageError):
            store.promote(name, token_v1, 0, approval_v1)

    def test_wrong_expected_revision_rejected(self):
        store = self.make_store()
        name = "expected.bin"
        data = b"expected check"
        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)

        # Approval claims expected=1 while the store is still at revision 0.
        bad_approval = self.signer.sign_promotion("test-scope", name, token, 1, digest)
        with self.assertRaises(StorageError) as ctx:
            store.promote(name, token, 1, bad_approval)
        self.assertIn("Revision mismatch", str(ctx.exception))
        self.assertEqual(store.revision(name), 0)

        # Negative / non-int expected at the store boundary is StorageError.
        good_approval = self.signer.sign_promotion("test-scope", name, token, 0, digest)
        with self.assertRaises(StorageError):
            store.promote(name, token, -1, good_approval)
        with self.assertRaises(StorageError):
            store.promote(name, token, True, good_approval)  # type: ignore[arg-type]

        # Correct expected works.
        self.assertEqual(store.promote(name, token, 0, good_approval), 1)

        # A second promotion with the stale expected=0 approval now fails.
        with self.assertRaises(StorageError):
            store.promote(name, token, 0, good_approval)

    def test_wrong_scope_signature_rejected(self):
        store = self.make_store(scope="scope-a")
        name = "scoped.txt"
        data = b"scope bound"
        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)

        foreign_scope_approval = self.signer.sign_promotion(
            "scope-b", name, token, 0, digest
        )
        with self.assertRaises(StorageError):
            store.promote(name, token, 0, foreign_scope_approval)

        # Same scope works.
        approval = self.signer.sign_promotion("scope-a", name, token, 0, digest)
        self.assertEqual(store.promote(name, token, 0, approval), 1)

    def test_bad_signature_and_untrusted_key_rejected_and_state_kept(self):
        store = self.make_store()
        name = "sig.bin"
        data = b"signature verification"
        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)
        approval = self.signer.sign_promotion("test-scope", name, token, 0, digest)

        # Tamper with the signature hex.
        tampered = approval.__class__(
            approval.keyid,
            ("00" if approval.signature[:2] != "00" else "01") + approval.signature[2:],
        )
        with self.assertRaises(StorageError):
            store.promote(name, token, 0, tampered)
        self.assertEqual(store.revision(name), 0)

        # Approval from a different, untrusted key is rejected.
        other_signer = CryptoSigner.generate_ed25519()
        other_approval = other_signer.sign_promotion(
            "test-scope", name, token, 0, digest
        )
        with self.assertRaises(StorageError):
            store.promote(name, token, 0, other_approval)
        self.assertEqual(store.revision(name), 0)

        # A store trusting the other key rejects the repo key approval and
        # accepts the other key's approval.
        other_store = ReleaseStore(
            self.root / "other-key", "test-scope", [other_signer.public_key]
        )
        other_token = other_store.stage(name, io.BytesIO(data))
        other_digest = sha256_hex(data)
        repo_approval_for_other = self.signer.sign_promotion(
            "test-scope", name, other_token, 0, other_digest
        )
        with self.assertRaises(StorageError):
            other_store.promote(name, other_token, 0, repo_approval_for_other)
        other_approval_for_other = other_signer.sign_promotion(
            "test-scope", name, other_token, 0, other_digest
        )
        self.assertEqual(
            other_store.promote(name, other_token, 0, other_approval_for_other),
            1,
        )

        # The original correct approval still works after failed attempts:
        # failed operations must not consume the token or change state.
        self.assertEqual(store.promote(name, token, 0, approval), 1)

    def test_corrupt_pending_bytes_fail_and_keep_state(self):
        store = self.make_store()
        name = "corrupt.bin"
        data = b"original pending bytes" * 10
        token = store.stage(name, io.BytesIO(data))
        digest = sha256_hex(data)
        approval = self.signer.sign_promotion("test-scope", name, token, 0, digest)

        pending_blob = self.root / name / "pending" / f"{token}.bin"
        with open(pending_blob, "r+b") as handle:
            handle.seek(0)
            handle.write(b"X")

        with self.assertRaises(StorageError) as ctx:
            store.promote(name, token, 0, approval)
        self.assertIn("digest mismatch", str(ctx.exception))
        self.assertEqual(store.revision(name), 0)

    def test_get_missing_and_bad_revisions(self):
        store = self.make_store()

        with self.assertRaises(StorageError):
            with store.get("never-released.txt") as f:
                f.read()

        name = "rev.txt"
        data1 = b"revision one"
        token1 = store.stage(name, io.BytesIO(data1))
        d1 = sha256_hex(data1)
        a1 = self.signer.sign_promotion("test-scope", name, token1, 0, d1)
        store.promote(name, token1, 0, a1)

        with self.assertRaises(StorageError):
            with store.get(name, revision=0) as f:
                f.read()
        with self.assertRaises(StorageError):
            with store.get(name, revision=2) as f:
                f.read()
        with self.assertRaises(StorageError):
            with store.get(name, revision=-1) as f:
                pass
        with self.assertRaises(StorageError):
            with store.get(name, revision="1") as f:  # type: ignore[arg-type]
                pass

    def test_multiple_revisions_pinning_and_hash(self):
        store = self.make_store()
        name = "versions.bin"
        versions = [b"version %d bytes\n" % i for i in range(1, 4)]
        digests = [sha256_hex(v) for v in versions]

        for revision, (data, digest) in enumerate(zip(versions, digests), start=0):
            token = store.stage(name, io.BytesIO(data))
            approval = self.signer.sign_promotion(
                "test-scope", name, token, revision, digest
            )
            new_rev = store.promote(name, token, revision, approval)
            self.assertEqual(new_rev, revision + 1)

        self.assertEqual(store.revision(name), 3)

        # Current read is revision 3.
        with store.get(name) as f:
            self.assertEqual(f.read(), versions[2])
        self.assertEqual(
            sslib_hash.digest_filename(name, storage_backend=store).hexdigest(),
            digests[2],
        )

        # Every pinned revision reads its immutable bytes and matching hash.
        for rev, (data, digest) in enumerate(zip(versions, digests), start=1):
            with store.get(name, revision=rev) as f:
                self.assertEqual(f.read(), data)
            self.assertEqual(
                sslib_hash.digest_filename(
                    name, storage_backend=store, revision=rev
                ).hexdigest(),
                digest,
            )

        # Opening revision 1 while revision 3 is current is unaffected by
        # later promotions (already covered by immutability, re-check).
        with store.get(name, revision=1) as f:
            self.assertEqual(f.read(), versions[0])

    def test_open_stream_stable_across_promotion(self):
        store = self.make_store()
        name = "stream-stable.bin"
        data1 = b"A" * 100_000
        token1 = store.stage(name, io.BytesIO(data1))
        approval1 = self.signer.sign_promotion(
            "test-scope", name, token1, 0, sha256_hex(data1)
        )
        store.promote(name, token1, 0, approval1)

        with store.get(name) as old_stream:
            self.assertEqual(old_stream.read(10), b"A" * 10)

            data2 = b"B" * 100_000
            token2 = store.stage(name, io.BytesIO(data2))
            approval2 = self.signer.sign_promotion(
                "test-scope", name, token2, 1, sha256_hex(data2)
            )
            store.promote(name, token2, 1, approval2)

            # The already-open stream still serves the original revision.
            old_stream.seek(0)
            self.assertEqual(old_stream.read(), data1)

        with store.get(name) as current:
            self.assertEqual(current.read(), data2)
        with store.get(name, revision=1) as rev1:
            self.assertEqual(rev1.read(), data1)

    def test_reopen_store_continues_history(self):
        name = "persist.bin"
        data = b"persisted across reopen"
        store1 = self.make_store(scope="persist-scope")
        token = store1.stage(name, io.BytesIO(data))
        approval = self.signer.sign_promotion(
            "persist-scope", name, token, 0, sha256_hex(data)
        )
        store1.promote(name, token, 0, approval)
        del store1

        # Reopen the same root with a fresh instance and same scope/keys.
        store2 = ReleaseStore(self.root, "persist-scope", [self.public_key])
        self.assertEqual(store2.revision(name), 1)
        with store2.get(name, revision=1) as f:
            self.assertEqual(f.read(), data)

        # A new pending review survives reopen as well.
        data2 = b"pending after reopen"
        token2 = store2.stage(name, io.BytesIO(data2))
        store3 = ReleaseStore(self.root, "persist-scope", [self.public_key])
        with store3.preview(name, token2) as review:
            self.assertEqual(review.read(), data2)
        approval2 = self.signer.sign_promotion(
            "persist-scope", name, token2, 1, sha256_hex(data2)
        )
        self.assertEqual(store3.promote(name, token2, 1, approval2), 2)

        # A different scope does not validate the same approval statement.
        store4 = ReleaseStore(self.root, "other-scope", [self.public_key])
        data3 = b"scope test"
        token3 = store4.stage(name, io.BytesIO(data3))
        wrong_scope_approval = self.signer.sign_promotion(
            "persist-scope", name, token3, 2, sha256_hex(data3)
        )
        with self.assertRaises(StorageError):
            store4.promote(name, token3, 2, wrong_scope_approval)

    def test_multiprocess_contention_exactly_one_promotion(self):
        store = self.make_store(scope="contend-scope")
        name = "contended.bin"
        payload = b"same name same revision" * 200
        token = store.stage(name, io.BytesIO(payload))
        digest = sha256_hex(payload)
        approval = self.signer.sign_promotion("contend-scope", name, token, 0, digest)

        key_dict = self.public_key.to_dict()
        key_dict["keyid"] = self.public_key.keyid
        sig_dict = approval.to_dict()

        n_processes = 6
        ctx = mp.get_context("fork")
        barrier = ctx.Barrier(n_processes)
        queue: mp.Queue = ctx.Queue()

        job = {
            "root": str(self.root),
            "scope": "contend-scope",
            "key_dict": key_dict,
            "name": name,
            "token": token,
            "expected": 0,
            "sig_dict": sig_dict,
            "barrier": barrier,
            "queue": queue,
        }
        processes = [
            ctx.Process(target=promote_worker, args=(job,)) for _ in range(n_processes)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=60)
            if process.is_alive():
                process.kill()
                self.fail("contention worker did not finish in time")

        outcomes = []
        while not queue.empty():
            outcomes.append(queue.get())

        wins = [o for o in outcomes if o[0] == "ok"]
        losses = [o for o in outcomes if o[0] == "storage-error"]
        errors = [o for o in outcomes if o[0] not in ("ok", "storage-error")]

        self.assertEqual(len(outcomes), n_processes, outcomes)
        self.assertEqual(len(wins), 1, outcomes)
        self.assertEqual(wins[0][1], 1)
        self.assertEqual(len(losses), n_processes - 1)
        self.assertEqual(errors, [])

        self.assertEqual(store.revision(name), 1)
        with store.get(name) as f:
            self.assertEqual(f.read(), payload)

    def test_thread_contention_exactly_one_promotion(self):
        store = self.make_store(scope="thread-scope")
        name = "thread-contended.bin"
        payload = b"thread contention" * 100
        token = store.stage(name, io.BytesIO(payload))
        approval = self.signer.sign_promotion(
            "thread-scope", name, token, 0, sha256_hex(payload)
        )

        outcomes: list[str] = []
        outcomes_lock = threading.Lock()

        def worker():
            try:
                store.promote(name, token, 0, approval)
                with outcomes_lock:
                    outcomes.append("ok")
            except StorageError:
                with outcomes_lock:
                    outcomes.append("error")

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
            self.assertFalse(thread.is_alive())

        self.assertEqual(outcomes.count("ok"), 1, outcomes)
        self.assertEqual(outcomes.count("error"), 5, outcomes)
        self.assertEqual(store.revision(name), 1)


class TestSignPromotionParameters(unittest.TestCase):
    """sign_promotion signing-parameter errors are ValueError."""

    @classmethod
    def setUpClass(cls):
        if not CRYPTO_AVAILABLE:
            raise unittest.SkipTest("cryptography required")
        cls.public_key, cls.signer = load_ed25519_signer()

    def test_invalid_parameters_raise_value_error(self):
        valid = dict(
            scope="scope",
            name="artifact.txt",
            token="a" * 32,
            expected=0,
            sha256="a" * 64,
        )
        invalid_overrides = [
            {"scope": ""},
            {"scope": "badé"},
            {"scope": 123},
            {"name": ""},
            {"name": "bad/name"},
            {"name": ".hidden"},
            {"name": "-dash"},
            {"name": "ok name"},
            {"token": ""},
            {"token": "bad token!"},
            {"token": 123},
            {"expected": -1},
            {"expected": "0"},
            {"expected": True},
            {"expected": 1.0},
            {"sha256": ""},
            {"sha256": "A" * 64},  # uppercase not accepted
            {"sha256": "0" * 63},
            {"sha256": "z" * 64},
            {"sha256": 123},
        ]
        for override in invalid_overrides:
            kwargs = dict(valid)
            kwargs.update(override)
            with self.subTest(override=override):
                with self.assertRaises(ValueError):
                    self.signer.sign_promotion(**kwargs)

    def test_valid_parameters_return_signature_over_canonical_message(self):
        sig = self.signer.sign_promotion("s", "n", "t", 7, "0" * 64)
        self.assertIsNotNone(sig.keyid)
        # The signature verifies against the canonical five-field message.
        self.public_key.verify_signature(
            sig, promotion_message("s", "n", "t", 7, "0" * 64)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
