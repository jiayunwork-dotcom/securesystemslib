ReleaseStore: reviewed artifacts with signature-gated releases
==============================================================

.. currentmodule:: securesystemslib.storage

``ReleaseStore`` is a local-directory store for artifacts that go through a
*stage → review → signed promotion* workflow. It lives in
:mod:`securesystemslib.storage` alongside the generic storage backends, but
implements the release-specific API described below.

The problem it solves
---------------------

An artifact may be submitted for review (``stage``), reviewed (``preview``),
and only released after an approver signs a promotion statement. If the
publisher uploads a *new* version while an approval for the previous version is
still in flight, that late approval must not release the new bytes.

``ReleaseStore`` binds every promotion approval to all of the following:

* the release **scope** (a non-empty ASCII domain identifier);
* the artifact **name** (matching ``[A-Za-z0-9][A-Za-z0-9._-]*``);
* the unique **token** of the exact staged review version;
* the **expected** in-use revision (non-negative integer);
* the **SHA-256 digest** of the exact pending review bytes.

A promotion succeeds only when a trusted key verifies the dedicated
``Signer.sign_promotion`` signature and every value still matches the current
on-disk state. Re-staging replaces the pending token, and promoting advances
the revision, so stale or late approvals are rejected.

Durability and concurrency
--------------------------

* State is kept as JSON metadata plus immutable blob files under the store
  root; every metadata update is an atomic temp-file-plus-``os.replace`` swap.
  A failed operation leaves the previous state intact, and an interrupted
  process sees either the complete old state or the complete new state on
  reopen.
* A per-artifact cross-process lock (``fcntl.flock`` on POSIX) serializes the
  check-and-commit critical section. Multiple processes promoting the same
  name with the same expected revision release it at most once; all losers
  receive :class:`~securesystemslib.exceptions.StorageError`.
* Promoted revisions are immutable files. ``get(name)`` binds the returned
  stream to the revision resolved at open time, so a promotion that happens
  while a stream is open does not change the bytes the reader sees.
* Reopening the same ``root`` with the same ``scope`` and trusted keys
  continues the revision history and the current pending review.

Usage with the repository Ed25519 PEM keys
------------------------------------------

The repository ships Ed25519 test key pairs under
``tests/data/pems/``. The public PEM is loaded into an
:class:`~securesystemslib.signer.SSlibKey` and passed as the trusted key
list; the private PEM is loaded with the existing
:class:`~securesystemslib.signer.CryptoSigner` and reused via
:meth:`~securesystemslib.signer.Signer.sign_promotion`:

.. literalinclude:: release_store_usage.py
   :language: python
   :linenos:

The core call sequence is:

.. code-block:: python

    from securesystemslib import hash as sslib_hash
    from securesystemslib.signer import CryptoSigner, SSlibKey
    from securesystemslib.storage import ReleaseStore

    # Trusted public key (here: the repository Ed25519 PEM).
    public_key = SSlibKey.from_crypto(load_pem_public_key(public_pem_bytes))
    signer = CryptoSigner.from_priv_key_uri(
        "file2:tests/data/pems/ed25519_private.pem", public_key
    )

    store = ReleaseStore("/path/to/root", "my-scope", [public_key])

    # Publisher side: stage a seekable binary stream, get a unique token.
    token = store.stage("app.tar.gz", io.BytesIO(artifact_bytes))

    # Reviewer side: read the exact pending bytes and hash them.
    with store.preview("app.tar.gz", token) as review:
        sha256_hex = sslib_hash.digest_fileobject(review).hexdigest()

    # Approval side: sign the five-field promotion statement.
    expected = store.revision("app.tar.gz")  # 0 before the first release
    approval = signer.sign_promotion(
        "my-scope", "app.tar.gz", token, expected, sha256_hex
    )

    # Store side: verify, check revision/token/bytes, consume token, release.
    new_revision = store.promote("app.tar.gz", token, expected, approval)
    assert new_revision == expected + 1

    # Readers use the current revision or pin an explicit one.
    with store.get("app.tar.gz") as f:
        current_bytes = f.read()

    digest = sslib_hash.digest_filename(
        "app.tar.gz", storage_backend=store, revision=new_revision
    ).hexdigest()

Where errors are raised
-----------------------

* ``ValueError`` -- malformed signing parameters passed to
  :meth:`~securesystemslib.signer.Signer.sign_promotion` (empty/non-ASCII
  scope, name outside the grammar, bad token, negative/non-integer
  ``expected``, or a SHA-256 that is not 64 lowercase hex characters).
* :class:`~securesystemslib.exceptions.StorageError` -- missing artifact or
  revision, revision/token mismatch, invalid ``ReleaseStore`` parameters
  (root/scope/keys/name), signature verification failure (including an
  unknown/untrusted key id), or any filesystem/I/O failure.

The regular :class:`FilesystemBackend` and the existing
:func:`~securesystemslib.hash.digest_filename` behavior are unchanged when
``revision`` is not supplied; the ``revision`` keyword is only forwarded to
backends that accept it (such as ``ReleaseStore.get``).

API reference
-------------

.. autoclass:: securesystemslib.storage.ReleaseStore
   :members:
   :special-members: __init__

The signing side is the concrete method
:meth:`securesystemslib.signer.Signer.sign_promotion` on the existing
:class:`~securesystemslib.signer.Signer` interface (see :doc:`signer` for the
full Signer API and key loading).

.. autofunction:: securesystemslib.hash.digest_filename
