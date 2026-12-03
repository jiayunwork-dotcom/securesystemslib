Disclosure: signed selective views
==================================

.. currentmodule:: securesystemslib.dsse

The :class:`Disclosure` API implements **artifact declarations that are
distributed on demand**: an issuer signs one structured mapping of named
fields with an existing :class:`~securesystemslib.signer.Signer`, and each
recipient receives only the fields they need as an independent *view*. A
reviewer can trim a received view further, forward the trimmed JSON to
another party, and every recipient verifies the visible fields against the
one original signature — without ever accessing a private key or the hidden
fields.

The construction is a salted Merkle commitment:

* Every field ``name -> value`` is committed with a per-field random salt and
  the type-preserving strict canonical JSON encoding from
  :func:`securesystemslib.formats.encode_canonical`
  (``strict_json=True``). Nested object key order does not affect the
  commitment.
* The sorted field commitments form a Merkle tree. The single signature is
  over a statement binding the random ``statement_id``, the original number
  of fields and the Merkle root.
* A view's ``proof`` carries the original signature and compact inclusion
  paths for exactly its visible fields (unpadded URL-safe base64 hashes).
  Hidden field names, values and salts never leave the issuer; the random
  per-field salts also keep exposed sibling commitments resistant to guessing
  low-entropy hidden values.
* Verification recomputes each visible leaf and root, checks that all entries
  fold to the same root, and verifies the original signature with any of the
  trusted keys passed to :meth:`Disclosure.verify`.

Issuance
--------

Load any existing signer (here the repository Ed25519 test fixture) and call
:meth:`Disclosure.issue`:

.. code-block:: python

    import json
    from pathlib import Path

    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    from securesystemslib.dsse import Disclosure
    from securesystemslib.signer import CryptoSigner

    pem = Path("tests/data/pems/ed25519_private.pem").read_bytes()
    signer = CryptoSigner(load_pem_private_key(pem, None))

    fields = {
        "artifact": "widget-1.2.3",
        "sha256": "9f86d081...",
        "size_bytes": 4096,
        "signed": True,
        "maintainers": ["alice", "bob"],
        "metadata": {"build": 42, "tags": ["release"]},
    }
    disclosure = Disclosure.issue(fields, signer)

The ``fields`` mapping must be non-empty with non-empty string keys. Values
may be strings, integers, booleans, ``None``, lists and string-keyed
dictionaries, nested recursively. Invalid input raises ``ValueError``; the
mapping is deep-copied, so mutating the caller's data after issuance does
not affect the declaration.

Selecting and forwarding a view
-------------------------------

Use :meth:`Disclosure.select` with a non-empty list of visible field names.
Duplicate names or names that are not visible raise ``ValueError``:

.. code-block:: python

    view = disclosure.select(["artifact", "sha256"])

    # The view is a plain JSON-serializable dict with exactly the
    # "statement_id", "fields" and "proof" keys.
    message = json.dumps(view.to_dict(), separators=(",", ":"))

The compact representation keeps even a one-field proof for a 256-field
Ed25519 declaration well below 512 bytes (the proof contains the 64-byte
signature, one salt and eight 32-byte Merkle siblings, all base64-encoded).

Reopening, further trimming and verification
--------------------------------------------

The receiver reopens the JSON with :meth:`Disclosure.from_dict` (malformed
data raises ``ValueError``), trims the view with :meth:`Disclosure.select`
and verifies with the trusted public keys:

.. code-block:: python

    received = Disclosure.from_dict(json.loads(message))

    # A reviewer may keep only a subset of the fields they received.
    smaller = received.select(["artifact"])

    # Returns a fresh deep copy of the authenticated visible fields;
    # tampered values, renamed keys or proof material moved between two
    # independently issued statements raise VerificationError.
    visible_fields = smaller.verify([signer.public_key])
    assert visible_fields == {"artifact": "widget-1.2.3"}

:meth:`Disclosure.verify` accepts a list of trusted
:class:`~securesystemslib.signer.Key` objects (for example
``[signer.public_key]``) and authenticates every visible key, JSON type and
value against the original signature and the same ``statement_id``. The view
can be verified repeatedly; mutating the returned dictionary does not affect
the view.

API reference
------------

.. autoclass:: Disclosure
   :members:

.. autofunction:: securesystemslib.formats.encode_canonical

The ordinary :class:`~securesystemslib.dsse.Envelope` DSSE API and the
default (legacy) canonical JSON encoding are unchanged.
