"""Dead Simple Signing Envelope"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import logging
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from securesystemslib import exceptions
from securesystemslib._internal.utils import b64dec, b64enc
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import Key, Signature, Signer

logger = logging.getLogger(__name__)

# Protocol/domain separation constants for signed Disclosures.
_DISCLOSURE_PROTOCOL = "securesystemslib.Disclosure/v1"
_LEAF_DOMAIN = b"securesystemslib.Disclosure/leaf/v1\x00"
_PADDING_DOMAIN = b"securesystemslib.Disclosure/padding/v1"

# SHA-256 digest size and per-field salt size in bytes.
_HASH_BYTES = 32
_SALT_BYTES = 16

# Unicode lone-surrogate code point range (UTF-16 surrogate halves).
_SURROGATE_MIN = 0xD800
_SURROGATE_MAX = 0xDFFF

# Compact proof array shapes: [signature, field_count, items] and
# [leaf_index, salt, inclusion_path].
_PROOF_PARTS = 3
_PROOF_ITEM_PARTS = 3


class Envelope:
    """DSSE Envelope to provide interface for signing arbitrary data.

    Attributes:
        payload: Arbitrary byte sequence of serialized body.
        payload_type: string that identifies how to interpret payload.
        signatures: dict of Signature key id and Signatures.

    """

    def __init__(
        self,
        payload: bytes,
        payload_type: str,
        signatures: dict[str, Signature],
    ):
        self.payload = payload
        self.payload_type = payload_type
        self.signatures = signatures

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, Envelope):
            return False

        return (
            self.payload == other.payload
            and self.payload_type == other.payload_type
            and self.signatures == other.signatures
        )

    def __hash__(self) -> int:
        return hash((self.payload, self.payload_type, self.signatures))

    @classmethod
    def from_dict(cls, data: dict) -> Envelope:
        """Creates a DSSE Envelope from its JSON/dict representation.

        Arguments:
            data: A dict containing a valid payload, payloadType and signatures

        Raises:
            KeyError: If any of the "payload", "payloadType" and "signatures"
                fields are missing from the "data".

            FormatError: If signature in "signatures" is incorrect.

        Returns:
            A "Envelope" instance.
        """

        payload = b64dec(data["payload"])
        payload_type = data["payloadType"]

        signatures = {}
        for signature in data["signatures"]:
            signature["sig"] = b64dec(signature["sig"]).hex()
            signature = Signature.from_dict(signature)  # noqa: PLW2901
            if signature.keyid in signatures:
                raise ValueError(
                    f"Multiple signatures found for keyid {signature.keyid}"
                )
            signatures[signature.keyid] = signature

        return cls(payload, payload_type, signatures)

    def to_dict(self) -> dict:
        """Returns the JSON-serializable dictionary representation of self."""

        signatures = []
        for signature in self.signatures.values():
            sig_dict = signature.to_dict()
            sig_dict["sig"] = b64enc(bytes.fromhex(sig_dict["sig"]))
            signatures.append(sig_dict)

        return {
            "payload": b64enc(self.payload),
            "payloadType": self.payload_type,
            "signatures": signatures,
        }

    def pae(self) -> bytes:
        """Pre-Auth-Encoding byte sequence of self."""

        return b"DSSEv1 %d %b %d %b" % (
            len(self.payload_type),
            self.payload_type.encode("utf-8"),
            len(self.payload),
            self.payload,
        )

    def sign(self, signer: Signer) -> Signature:
        """Sign the payload and create the signature.

        Arguments:
            signer: A "Signer" class instance.

        Returns:
            A "Signature" instance.
        """

        signature = signer.sign(self.pae())
        self.signatures[signature.keyid] = signature

        return signature

    def verify(self, keys: list[Key], threshold: int) -> dict[str, Key]:
        """Verify the payload with the provided Keys.

        Arguments:
            keys: A list of public keys to verify the signatures.
            threshold: Number of signatures needed to pass the verification.

        Raises:
            ValueError: If "threshold" is not valid.
            VerificationError: If the enclosed signatures do not pass the
                verification.

        Note:
            Mandating keyid in signatures and matching them with keyid of Key
            in order to consider them for verification, is not DSSE spec
            compliant (Issue #416).

        Returns:
            A dict of the threshold of unique public keys that verified a
            signature.
        """

        accepted_keys = {}
        pae = self.pae()

        # checks for threshold value.
        if threshold <= 0:
            raise ValueError("Threshold must be greater than 0")

        if len(keys) < threshold:
            raise ValueError("Number of keys can't be less than threshold")

        for signature in self.signatures.values():
            for key in keys:
                # If Signature keyid doesn't match with Key, skip.
                if not key.keyid == signature.keyid:
                    continue

                # If a key verifies the signature, we exit and use the result.
                try:
                    key.verify_signature(signature, pae)
                    accepted_keys[key.keyid] = key
                    break
                except exceptions.UnverifiedSignatureError:
                    continue

            # Break, if amount of accepted_keys are more than threshold.
            if len(accepted_keys) >= threshold:
                break

        if threshold > len(accepted_keys):
            raise exceptions.VerificationError(
                "Accepted signatures do not match threshold,"
                f" Found: {len(accepted_keys)}, Expected {threshold}"
            )

        return accepted_keys


# ---------------------------------------------------------------------------
# Signed, selectively disclosable field declarations
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 (compact JSON representation)."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    """Decode unpadded (or padded) URL-safe/base64 string produced by the encoder."""
    if not isinstance(text, str):
        raise ValueError("base64 proof data must be a string")
    padded = text + "=" * (-len(text) % 4)
    try:
        # binascii.Error is a subclass of ValueError.
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except ValueError as e:
        raise ValueError(f"Invalid base64 proof data: {text!r}") from e


def _reject_lone_surrogates(value: str, location: str) -> None:
    """Raise ValueError if a string contains a Unicode lone surrogate."""
    for char in value:
        code_point = ord(char)
        if _SURROGATE_MIN <= code_point <= _SURROGATE_MAX:
            raise ValueError(
                f"Field string at {location} contains a Unicode lone surrogate"
            )


def _validate_field_value(value: Any, location: str) -> None:
    """Recursively validate the JSON-compatible value model of Disclosure fields.

    Allowed values are ``str``, ``int`` (but not ``bool`` confusion: ``bool``
    is accepted on its own), ``bool``, ``None``, ``list`` and ``dict`` with
    non-empty string keys. Nested values follow the same rules.

    Raises:
        ValueError: If the value or any nested value is not allowed, or a
            string contains a Unicode lone surrogate.
    """
    if value is None or isinstance(value, (str, bool, int)):
        if isinstance(value, str):
            _reject_lone_surrogates(value, location)
        return

    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_field_value(item, f"{location}[{index}]")
        return

    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise ValueError(
                    f"Dictionary keys at {location} must be non-empty strings"
                )
            _validate_field_value(item, f"{location}.{key}")
        return

    raise ValueError(
        f"Unsupported field value at {location}: "
        f"{type(value).__name__} (allowed: str, int, bool, None, list, dict)"
    )


def _validate_fields(fields: Any) -> dict[str, Any]:
    """Validate the top-level ``fields`` mapping passed to ``Disclosure.issue``.

    Raises:
        ValueError: If ``fields`` is not a non-empty dict with non-empty
            string keys and JSON-compatible values.
    """
    if not isinstance(fields, dict) or not fields:
        raise ValueError("Disclosure fields must be a non-empty dictionary")

    for key, value in fields.items():
        if not isinstance(key, str) or not key:
            raise ValueError("Disclosure field names must be non-empty strings")
        _validate_field_value(value, f"fields[{key!r}]")

    return fields


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _canonical_json_bytes(object: dict[str, Any]) -> bytes:
    """Strict canonical JSON encoding of ``object`` as UTF-8 bytes."""
    encoded = encode_canonical(object, strict_json=True)
    if not isinstance(encoded, str):  # pragma: no cover - no output_function
        raise exceptions.FormatError("Failed to encode Disclosure data as JSON")
    return encoded.encode("utf-8")


def _leaf_hash(statement_id: str, name: str, value: Any, salt: bytes) -> bytes:
    """Commit to one field's name, JSON type-preserving value and random salt.

    The value is encoded with strict canonical JSON, so nested object key
    order is irrelevant and the JSON type (e.g. ``true`` vs ``1`` or
    ``"1"``) is bound into the commitment. The per-field random salt makes
    hidden leaf commitments resistant to dictionary guessing of low-entropy
    values even when a sibling leaf hash is exposed in a Merkle path.
    """
    record = {
        "protocol": _DISCLOSURE_PROTOCOL,
        "statement_id": statement_id,
        "name": name,
        "value": value,
        "salt": _b64url_encode(salt),
    }
    return _sha256(_LEAF_DOMAIN + _canonical_json_bytes(record))


def _padding_leaf_hash() -> bytes:
    """Deterministic commitment used for unused slots of a perfect tree."""
    return _sha256(_PADDING_DOMAIN)


def _build_merkle_tree(
    leaf_hashes: list[bytes],
) -> tuple[list[list[bytes]], int]:
    """Build a perfect binary Merkle tree over ordered leaf hashes.

    The number of leaves is padded with deterministic padding commitments to
    the next power of two. Returns the bottom-up level lists (level 0 being
    the leaves) and the tree depth (``0`` for a single leaf).
    """
    count = len(leaf_hashes)
    depth = (count - 1).bit_length()
    size = 1 << depth

    levels: list[list[bytes]] = [
        list(leaf_hashes) + [_padding_leaf_hash()] * (size - count)
    ]
    while len(levels[-1]) > 1:
        previous = levels[-1]
        current = [
            _sha256(previous[i] + previous[i + 1]) for i in range(0, len(previous), 2)
        ]
        levels.append(current)

    return levels, depth


def _inclusion_path(
    levels: Sequence[Sequence[bytes]], index: int, depth: int
) -> tuple[bytes, ...]:
    """Return the bottom-up sibling hashes for the leaf at ``index``."""
    path: list[bytes] = []
    current_index = index
    for level in range(depth):
        path.append(levels[level][current_index ^ 1])
        current_index >>= 1
    return tuple(path)


def _root_from_path(leaf_hash: bytes, index: int, path: Sequence[bytes]) -> bytes:
    """Recompute the Merkle root from a leaf and its bottom-up inclusion path.

    Bit ``level`` of ``index`` selects the side of the node at that level:
    ``0`` means the accumulated node is the left child, ``1`` the right child.
    """
    node = leaf_hash
    for level, sibling in enumerate(path):
        if (index >> level) & 1:
            node = _sha256(sibling + node)
        else:
            node = _sha256(node + sibling)
    return node


def _statement_bytes(statement_id: str, field_count: int, root: bytes) -> bytes:
    """Deterministic bytes that the original Signer signs.

    The signed statement binds the statement identifier, the original
    number of fields and the Merkle root of all field commitments.
    """
    statement = {
        "protocol": _DISCLOSURE_PROTOCOL,
        "statement_id": statement_id,
        "field_count": field_count,
        "root": _b64url_encode(root),
    }
    return _canonical_json_bytes(statement)


@dataclass(frozen=True)
class _ProofEntry:
    """One visible field's position and inclusion proof material."""

    index: int
    salt: bytes
    path: tuple[bytes, ...]


class Disclosure:
    """A signed field declaration that supports selective, verifiable views.

    A ``Disclosure`` is created with :meth:`issue`, which validates and
    deep-copies the field mapping, commits every field to a salted Merkle
    tree and signs the resulting root (bound to a random statement
    identifier and the original field count) with an existing
    :class:`~securesystemslib.signer.Signer`.

    Use :meth:`select` to derive an independent view containing only the
    requested field names. Views are JSON-serializable via :meth:`to_dict`
    and reopenable with :meth:`from_dict`; a reopened view can be trimmed
    further with :meth:`select` without access to a private key, because it
    carries the original signature and the inclusion paths of its visible
    fields. :meth:`verify` checks every visible field's key, JSON type and
    value against the original signature and returns a fresh copy of the
    authenticated fields.

    Usage::

        import json
        from cryptography.hazmat.primitives.serialization import (
            load_pem_private_key,
        )
        from securesystemslib.dsse import Disclosure
        from securesystemslib.signer import CryptoSigner

        with open("ed25519_private.pem", "rb") as f:
            signer = CryptoSigner(load_pem_private_key(f.read(), None))

        disclosure = Disclosure.issue(
            {"name": "widget", "count": 3, "tags": ["a", "b"]}, signer
        )

        # Issuer or forwarder distributes a one-field view as compact JSON.
        view = disclosure.select(["name"])
        message = json.dumps(view.to_dict(), separators=(",", ":"))

        # Reviewer reopens the forwarded JSON, trims it further and verifies.
        received = Disclosure.from_dict(json.loads(message))
        smaller = received.select(["name"])
        fields = smaller.verify([signer.public_key])
        assert fields == {"name": "widget"}
    """

    def __init__(
        self,
        statement_id: str,
        field_count: int | None,
        fields: dict[str, Any],
        signature: bytes,
        entries: list[_ProofEntry],
    ):
        self._statement_id = statement_id
        self._field_count = field_count
        self._fields = fields
        self._signature = signature
        self._entries = entries
        # Entries reachable via select(): one per visible field. For an
        # issued Disclosure the visible fields are all issued fields, so
        # this map covers every field; for a reopened view it covers only the
        # fields carried by the forwarded view.
        self._all_entries: dict[str, _ProofEntry] = dict(zip(fields, entries))

    @property
    def statement_id(self) -> str:
        """Unique identifier of the signed declaration."""
        return self._statement_id

    @property
    def field_count(self) -> int | None:
        """Original number of fields in the issued declaration."""
        return self._field_count

    @property
    def names(self) -> list[str]:
        """Names of the fields currently visible in this view."""
        return list(self._fields)

    @classmethod
    def issue(cls, fields: dict[str, Any], signer: Signer) -> Disclosure:
        """Create and sign a new Disclosure from ``fields`` using ``signer``.

        Args:
            fields: Non-empty mapping of non-empty string field names to
                JSON-compatible values (``str``, ``int``, ``bool``, ``None``,
                ``list`` or string-keyed ``dict``, nested recursively). The
                mapping is deep-copied, so later mutation of the caller's
                object does not affect the Disclosure.
            signer: An existing :class:`~securesystemslib.signer.Signer`
                (or any object implementing ``sign(bytes) -> Signature``).

        Raises:
            ValueError: If ``fields`` does not satisfy the field model.

        Returns:
            A signed :class:`Disclosure` containing all fields.
        """
        # Deep-copy before validation so the Disclosure never aliases the
        # caller's mapping or any nested mutable value.
        fields_copy = copy.deepcopy(fields)
        _validate_fields(fields_copy)

        statement_id = secrets.token_hex(16)
        names_sorted = sorted(fields_copy)
        field_count = len(names_sorted)

        leaf_hashes: list[bytes] = []
        entries_by_name: dict[str, _ProofEntry] = {}

        for index, name in enumerate(names_sorted):
            salt = secrets.token_bytes(_SALT_BYTES)
            leaf_hash = _leaf_hash(statement_id, name, fields_copy[name], salt)
            leaf_hashes.append(leaf_hash)
            # The path is computed after the full tree is built; stash salt
            # and index, then attach the path below.
            entries_by_name[name] = _ProofEntry(index=index, salt=salt, path=())

        levels, depth = _build_merkle_tree(leaf_hashes)
        root = levels[depth][0]

        for index, name in enumerate(names_sorted):
            placeholder = entries_by_name[name]
            entries_by_name[name] = _ProofEntry(
                index=index,
                salt=placeholder.salt,
                path=_inclusion_path(levels, index, depth),
            )

        message = _statement_bytes(statement_id, field_count, root)
        signature = signer.sign(message)
        try:
            signature_bytes = bytes.fromhex(signature.signature)
        except (TypeError, ValueError) as e:
            raise ValueError("Signer returned an invalid hex-encoded signature") from e

        # Present the full Disclosure in the caller's original key order;
        # proof entries stay aligned with the visible fields.
        visible_fields = {
            name: copy.deepcopy(fields_copy[name]) for name in fields_copy
        }
        visible_entries = [entries_by_name[name] for name in fields_copy]

        return cls(
            statement_id=statement_id,
            field_count=field_count,
            fields=visible_fields,
            signature=signature_bytes,
            entries=visible_entries,
        )

    def select(self, names: Sequence[str]) -> Disclosure:
        """Return an independent view containing only ``names``.

        Args:
            names: Non-empty sequence of field names visible in this view.
                Duplicate names and names that are not visible raise
                ``ValueError``.

        Raises:
            ValueError: If ``names`` is empty, contains duplicates or names
                that are not part of this view.

        Returns:
            A new :class:`Disclosure` (a view) sharing the original signature
            and the inclusion proofs of the selected fields. The receiver
            (e.g. a reopened forwarded view) can select subsets of its
            currently visible names without a private key.
        """
        if isinstance(names, (str, bytes)) or not isinstance(names, Sequence):
            raise ValueError("select() requires a non-empty list of field names")
        if len(names) == 0:
            raise ValueError("select() requires at least one field name")

        selected_names: list[str] = []
        seen: set[str] = set()
        for name in names:
            if not isinstance(name, str) or not name:
                raise ValueError("Field names must be non-empty strings")
            if name in seen:
                raise ValueError(f"Duplicate field name in select(): {name!r}")
            seen.add(name)
            if name not in self._all_entries:
                raise ValueError(
                    f"Field {name!r} is not visible in this Disclosure view"
                )
            selected_names.append(name)

        selected_fields = {
            name: copy.deepcopy(self._fields[name]) for name in selected_names
        }
        selected_entries = [self._all_entries[name] for name in selected_names]

        return Disclosure(
            statement_id=self._statement_id,
            field_count=self._field_count,
            fields=selected_fields,
            signature=self._signature,
            entries=selected_entries,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable dictionary representation of the view.

        The mapping has exactly the ``statement_id``, ``fields`` and
        ``proof`` keys. ``proof`` is a compact, self-contained structure::

            [signature_b64url, original_field_count,
             [[leaf_index, salt_b64url, [sibling_hash_b64url, ...]], ...]]

        Proof entries are aligned by position with ``fields`` insertion
        order. No hidden field names, values or salts are included.
        """
        proof_items: list[list[Any]] = []
        for entry in self._entries:
            proof_items.append(
                [
                    entry.index,
                    _b64url_encode(entry.salt),
                    [_b64url_encode(sibling) for sibling in entry.path],
                ]
            )

        return {
            "statement_id": self._statement_id,
            "fields": copy.deepcopy(self._fields),
            "proof": [
                _b64url_encode(self._signature),
                self._field_count,
                proof_items,
            ],
        }

    @classmethod
    def from_dict(cls, data: Any) -> Disclosure:
        """Reopen a view from its JSON/dict representation.

        Args:
            data: A mapping as produced by :meth:`to_dict` (typically after a
                ``json.dumps``/``json.loads`` round trip).

        Raises:
            ValueError: If ``data`` or any of its contents have an invalid
                format. Cryptographic verification is performed separately
                by :meth:`verify` and raises
                :class:`~securesystemslib.exceptions.VerificationError`.
        """
        if not isinstance(data, dict):
            raise ValueError("Disclosure data must be a dictionary")

        try:
            statement_id = data["statement_id"]
            fields_data = data["fields"]
            proof_data = data["proof"]
        except KeyError as e:
            raise ValueError(
                f"Disclosure data is missing required key {e.args[0]!r}"
            ) from e

        if not isinstance(statement_id, str) or not statement_id:
            raise ValueError("Disclosure statement_id must be a non-empty string")

        if not isinstance(fields_data, dict) or not fields_data:
            raise ValueError("Disclosure fields must be a non-empty dictionary")

        fields: dict[str, Any] = {}
        for name, value in fields_data.items():
            if not isinstance(name, str) or not name:
                raise ValueError("Disclosure field names must be non-empty strings")
            _validate_field_value(value, f"fields[{name!r}]")
            fields[name] = copy.deepcopy(value)

        signature_bytes, field_count, entries = _parse_proof(proof_data)

        if field_count is not None and (
            not isinstance(field_count, int)
            or isinstance(field_count, bool)
            or field_count < len(fields)
        ):
            raise ValueError("Disclosure proof field_count is invalid")

        if len(entries) != len(fields):
            raise ValueError(
                "Disclosure proof entries do not match the number of visible fields"
            )

        return cls(
            statement_id=statement_id,
            field_count=field_count,
            fields=fields,
            signature=signature_bytes,
            entries=entries,
        )

    def verify(self, keys: list[Key]) -> dict[str, Any]:
        """Authenticate the visible fields against the original signature.

        Every visible ``(name, JSON type-preserving value)`` is recomputed
        into its salted leaf commitment, folded through its inclusion path
        to the statement Merkle root, and the single original signature over
        the statement binding ``statement_id``, original field count and root
        is checked against the trusted ``keys``.

        Args:
            keys: Trusted public keys (e.g. ``[signer.public_key]``).

        Raises:
            exceptions.VerificationError: If no trusted key verifies the
                original signature, any field/root binding is inconsistent,
                or the view has been tampered with or its proof material was
                moved from another Disclosure.

        Returns:
            A fresh deep copy of the authenticated visible field dictionary.
            Mutating the returned mapping never affects the Disclosure.
        """
        if not isinstance(keys, (list, tuple)) or len(keys) == 0:
            raise exceptions.VerificationError(
                "Disclosure.verify requires at least one trusted Key"
            )

        if self._field_count is None:
            raise exceptions.VerificationError(
                "Disclosure view is missing the original field count"
            )

        root: bytes | None = None
        for (name, value), entry in zip(self._fields.items(), self._entries):
            leaf_hash = _leaf_hash(self._statement_id, name, value, entry.salt)
            candidate_root = _root_from_path(leaf_hash, entry.index, entry.path)
            if root is None:
                root = candidate_root
            elif not hmac.compare_digest(root, candidate_root):
                raise exceptions.VerificationError(
                    "Disclosure view contains proof entries for different statements"
                )

        if root is None:
            raise exceptions.VerificationError(
                "Disclosure view contains no verifiable fields"
            )

        message = _statement_bytes(self._statement_id, self._field_count, root)
        signature_hex = self._signature.hex()

        for key in keys:
            signature = Signature(key.keyid, signature_hex)
            try:
                key.verify_signature(signature, message)
            except exceptions.UnverifiedSignatureError:
                continue
            # A trusted key verified the one original signature.
            break
        else:
            raise exceptions.VerificationError(
                "No trusted key verified the Disclosure signature"
            )

        return copy.deepcopy(self._fields)


def _parse_signature(value: Any) -> bytes:
    """Validate and decode the proof's signature element."""
    if not isinstance(value, str):
        raise ValueError("Disclosure proof signature must be a base64 string")
    try:
        signature = _b64url_decode(value)
    except ValueError as e:
        raise ValueError("Disclosure proof signature is not valid base64") from e
    if not signature:
        raise ValueError("Disclosure proof signature is empty")
    return signature


def _parse_field_count(value: Any) -> int | None:
    """Validate the proof's original field count element."""
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    raise ValueError("Disclosure proof field_count must be a non-negative int")


def _parse_path(value: Any) -> tuple[bytes, ...]:
    """Validate and decode one inclusion path (SHA-256 sibling digests)."""
    if not isinstance(value, list):
        raise ValueError("Disclosure proof path must be a list")
    path: list[bytes] = []
    for sibling_text in value:
        if not isinstance(sibling_text, str):
            raise ValueError("Disclosure proof path hash must be a string")
        sibling = _b64url_decode(sibling_text)
        if len(sibling) != _HASH_BYTES:
            raise ValueError("Disclosure proof path hashes must be SHA-256 digests")
        path.append(sibling)
    return tuple(path)


def _parse_proof_item(item: Any, expected_depth: int | None) -> tuple[_ProofEntry, int]:
    """Validate one ``[index, salt, path]`` proof item."""
    if not isinstance(item, list) or len(item) != _PROOF_ITEM_PARTS:
        raise ValueError("Invalid Disclosure proof item: expected [index, salt, path]")
    index_raw, salt_text, path_raw = item

    if isinstance(index_raw, bool) or not isinstance(index_raw, int):
        raise ValueError("Disclosure proof leaf index must be an integer")
    if index_raw < 0:
        raise ValueError("Disclosure proof leaf index must be non-negative")

    if not isinstance(salt_text, str):
        raise ValueError("Disclosure proof salt must be a base64 string")
    salt = _b64url_decode(salt_text)
    if not salt:
        raise ValueError("Disclosure proof salt is empty")

    path = _parse_path(path_raw)
    depth = len(path)
    if expected_depth is not None and depth != expected_depth:
        raise ValueError("Disclosure proof paths must have equal depth")
    if index_raw >= (1 << depth):
        raise ValueError("Disclosure proof leaf index is outside the tree")

    return _ProofEntry(index=index_raw, salt=salt, path=path), depth


def _parse_proof(
    proof: Any,
) -> tuple[bytes, int | None, list[_ProofEntry]]:
    """Validate and decode the compact proof structure.

    Returns the signature bytes, the original field count (``None`` if the
    proof omits it) and one :class:`_ProofEntry` per visible field.

    Raises:
        ValueError: If the proof has an invalid shape or encoding.
    """
    if not isinstance(proof, list) or len(proof) != _PROOF_PARTS:
        raise ValueError(
            "Invalid Disclosure proof: expected [signature, field_count, items]"
        )

    signature_bytes = _parse_signature(proof[0])
    field_count = _parse_field_count(proof[1])

    items_raw = proof[2]
    if not isinstance(items_raw, list) or not items_raw:
        raise ValueError("Disclosure proof items must be a non-empty list")

    entries: list[_ProofEntry] = []
    depth: int | None = None
    for item in items_raw:
        entry, depth = _parse_proof_item(item, depth)
        entries.append(entry)

    return signature_bytes, field_count, entries


# The object returned by ``Disclosure.select`` (and reopened via
# ``Disclosure.from_dict``) is a trimmed Disclosure view; the alias makes the
# view terminology explicit for callers that prefer the name ``View``.
View = Disclosure
