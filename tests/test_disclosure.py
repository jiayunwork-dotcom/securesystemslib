"""Tests for signed, selectively disclosable ``Disclosure`` views.

The tests exercise the public contract described in the Disclosure feature
specification: strict canonical JSON encoding, issuance with the repository
Ed25519 fixture, compact one-field proof size for 256 fields, selective
trimming (including after a JSON round trip), verification and tamper /
cross-statement replay rejection.
"""

import copy
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib import formats
from securesystemslib.dsse import Disclosure
from securesystemslib.exceptions import FormatError, VerificationError
from securesystemslib.signer import CryptoSigner

PEMS_DIR = Path(__file__).parent / "data" / "pems"


def _ed25519_signer() -> CryptoSigner:
    """Load the repository's unencrypted Ed25519 test fixture."""
    with open(PEMS_DIR / "ed25519_private.pem", "rb") as f:
        private_key = load_pem_private_key(f.read(), None)
    return CryptoSigner(private_key)


class TestEncodeCanonicalStrict(unittest.TestCase):
    """Strict canonical JSON used to authenticate Disclosure values."""

    def test_compact_sorted_and_round_trips(self):
        encode = formats.encode_canonical
        obj = {
            "z": [1, True, False, None, "é", {"b": 2, "a": 1}],
            "a": "text",
            "n": 10**40,
        }
        text = encode(obj, strict_json=True)

        # Compact, keys lexicographically sorted.
        self.assertNotIn(" ", text)
        expected_int = str(10**40)
        self.assertEqual(
            text,
            '{"a":"text","n":'
            + expected_int
            + ',"z":[1,true,false,null,"é",{"a":1,"b":2}]}',
        )
        # Original values and JSON types survive a JSON round trip.
        self.assertEqual(json.loads(text), obj)
        # The text is UTF-8 encodable.
        text.encode("utf-8")

    def test_nested_key_order_is_canonicalized(self):
        encode = formats.encode_canonical
        first = encode(
            {"outer": {"x": 1, "y": [1, 2, {"q": 3, "p": 4}]}}, strict_json=True
        )
        second = encode(
            {"outer": {"y": [1, 2, {"p": 4, "q": 3}], "x": 1}}, strict_json=True
        )
        self.assertEqual(first, second)

    def test_control_characters_are_escaped_and_round_trip(self):
        text = formats.encode_canonical('a"b\\c\n\r\t\b\f\x00', strict_json=True)
        self.assertTrue(text.startswith('"a\\"b\\\\c\\n\\r\\t\\b\\f\\u0000"'))
        self.assertEqual(json.loads(text), 'a"b\\c\n\r\t\b\f\x00')

    def test_bool_shorthand_positional(self):
        self.assertEqual(
            formats.encode_canonical({"b": 1, "a": 2}, True),
            '{"a":2,"b":1}',
        )

    def test_legacy_encoding_unchanged_by_default(self):
        encode = formats.encode_canonical
        self.assertEqual(encode({"x": 3, "y": 2}), '{"x":3,"y":2}')
        self.assertEqual(encode('"'), '"\\""')
        self.assertEqual(encode({"A": [99]}), '{"A":[99]}')

    def test_lone_surrogates_raise_format_error(self):
        for bad in ("\ud800", "\udfff", {"k": "\ud800"}, {"\ud800": 1}):
            with self.assertRaises(FormatError):
                formats.encode_canonical(bad, strict_json=True)

    def test_invalid_values_raise_format_error(self):
        for bad in (
            1.5,
            float("nan"),
            {"x": 1.0},
            {1: "a"},
            {"x": {1: 2}},
            {1, 2},
            object(),
        ):
            with self.assertRaises(FormatError):
                formats.encode_canonical(bad, strict_json=True)

    def test_output_function_with_strict(self):
        chunks: list[str] = []
        result = formats.encode_canonical(
            {"a": [1, 2]}, chunks.append, strict_json=True
        )
        self.assertIsNone(result)
        self.assertEqual("".join(chunks), '{"a":[1,2]}')


class TestDisclosureIssue(unittest.TestCase):
    """Disclosure.issue validation, signing and input isolation."""

    @classmethod
    def setUpClass(cls):
        cls.signer = _ed25519_signer()
        cls.key = cls.signer.public_key

    def test_issue_and_verify_all_types(self):
        fields = {
            "string": "héllo",
            "integer": 42,
            "boolean": True,
            "false": False,
            "nothing": None,
            "list": [1, "two", True, None, [3, 4]],
            "dict": {"nested": {"value": [True, None]}, "k": "v"},
        }
        disclosure = Disclosure.issue(fields, self.signer)
        self.assertIsInstance(disclosure.statement_id, str)
        self.assertEqual(len(disclosure.statement_id), 32)
        self.assertEqual(disclosure.field_count, len(fields))
        self.assertEqual(set(disclosure.names), set(fields))

        # The full issued Disclosure verifies as well.
        verified = disclosure.verify([self.key])
        self.assertEqual(verified, fields)

    def test_invalid_fields_raise_value_error(self):
        invalid_fields = [
            None,
            [],
            "fields",
            42,
            {},
            {"": "empty key"},
            {1: "integer key"},
            {"key": 1.5},
            {"key": float("inf")},
            {"key": {1: "non-string nested key"}},
            {"key": [1, 2.5]},
            {"key": {object()}},
            {"key": "\ud800"},
        ]
        for fields in invalid_fields:
            with self.assertRaises(ValueError, msg=f"fields={fields!r}"):
                Disclosure.issue(fields, self.signer)

    def test_input_mutation_after_issue_does_not_affect_disclosure(self):
        fields = {"a": {"x": [1, 2]}, "b": ["keep"], "c": "original"}
        disclosure = Disclosure.issue(fields, self.signer)

        fields["a"]["x"].append(3)
        fields["a"]["new"] = "mutated"
        fields["b"].append("mutated")
        fields["c"] = "mutated"
        fields["d"] = "added"

        view = disclosure.select(["a", "b", "c"])
        verified = view.verify([self.key])
        self.assertEqual(
            verified,
            {"a": {"x": [1, 2]}, "b": ["keep"], "c": "original"},
        )

    def test_issue_uses_signer_signature(self):
        disclosure = Disclosure.issue({"a": 1}, self.signer)
        # The proof carries the Ed25519 signature as 86 unpadded base64 chars.
        proof = disclosure.to_dict()["proof"]
        self.assertEqual(len(proof[0]), 86)
        # Verification with the matching key succeeds.
        self.assertEqual(disclosure.verify([self.key]), {"a": 1})


class TestDisclosureView(unittest.TestCase):
    """Selecting views, JSON forwarding and the proof size bound."""

    @classmethod
    def setUpClass(cls):
        cls.signer = _ed25519_signer()
        cls.key = cls.signer.public_key
        cls.field_count = 256
        cls.fields = {f"field_{i:03d}": i for i in range(cls.field_count)}
        cls.disclosure = Disclosure.issue(cls.fields, cls.signer)

    def test_single_field_proof_within_512_compact_json_bytes(self):
        max_size = 0
        for i in range(self.field_count):
            name = f"field_{i:03d}"
            view = self.disclosure.select([name])
            proof = view.to_dict()["proof"]

            compact = json.dumps(proof, separators=(",", ":"), ensure_ascii=False)
            size = len(compact.encode("utf-8"))
            max_size = max(max_size, size)
            self.assertLessEqual(
                size,
                512,
                msg=f"proof for {name} is {size} bytes",
            )

            # The strict canonical encoding of the proof has the same bound.
            canonical_size = len(
                formats.encode_canonical(proof, strict_json=True).encode("utf-8")
            )
            self.assertLessEqual(canonical_size, 512)

        self.assertLessEqual(max_size, 512)
        # Sanity: the bound is not met by a hex-encoded naive proof.
        self.assertGreater(max_size, 400)

    def test_every_single_view_round_trips_and_verifies(self):
        for i in range(0, self.field_count, 7):
            name = f"field_{i:03d}"
            view = self.disclosure.select([name])
            data = json.loads(json.dumps(view.to_dict()))

            self.assertEqual(set(data.keys()), {"statement_id", "fields", "proof"})
            self.assertEqual(data["fields"], {name: i})

            reopened = Disclosure.from_dict(data)
            self.assertEqual(reopened.verify([self.key]), {name: i})

    def test_select_preserves_requested_order_and_is_independent(self):
        view = self.disclosure.select(["field_005", "field_001"])
        self.assertEqual(view.names, ["field_005", "field_001"])
        self.assertEqual(
            view.verify([self.key]),
            {"field_005": 5, "field_001": 1},
        )

        # Selecting from a view never changes the parent view.
        trimmed = view.select(["field_001"])
        self.assertEqual(trimmed.names, ["field_001"])
        self.assertEqual(view.names, ["field_005", "field_001"])
        self.assertEqual(view.verify([self.key]), {"field_005": 5, "field_001": 1})

    def test_select_validation(self):
        view = self.disclosure.select(["field_000", "field_001"])

        for bad_names in (
            [],
            ["field_000", "field_000"],
            ["field_999"],
            [""],
            ["field_000", ""],
            "field_000",
            42,
        ):
            with self.assertRaises(ValueError, msg=f"names={bad_names!r}"):
                view.select(bad_names)

    def test_reopened_view_can_trim_without_private_key(self):
        view = self.disclosure.select(["field_010", "field_020", "field_030"])
        forwarded = Disclosure.from_dict(json.loads(json.dumps(view.to_dict())))

        # The reopened view only exposes its three fields.
        with self.assertRaises(ValueError):
            forwarded.select(["field_000"])

        smaller = forwarded.select(["field_020"])
        self.assertEqual(smaller.verify([self.key]), {"field_020": 20})

        # Trimming again yields the same authenticated field.
        smallest = smaller.select(["field_020"])
        self.assertEqual(smallest.verify([self.key]), {"field_020": 20})

        # The trimmed view can be serialized and forwarded again, and the
        # next recipient can reopen and verify without any private key.
        again = Disclosure.from_dict(json.loads(json.dumps(smaller.to_dict())))
        self.assertEqual(again.verify([self.key]), {"field_020": 20})
        self.assertEqual(
            again.select(["field_020"]).verify([self.key]), {"field_020": 20}
        )

    def test_hidden_names_values_and_guessable_material_absent(self):
        fields = {
            "public_name": "widget",
            "public_count": 7,
            "secret_pin": "1234",
            "secret_token": "s3cr3t-low-entropy-value",
            "deep": {"password": "hunter2", "ok": True},
        }
        disclosure = Disclosure.issue(fields, self.signer)
        view = disclosure.select(["public_name", "public_count"])

        raw = json.dumps(view.to_dict(), separators=(",", ":"), ensure_ascii=False)
        for secret_material in (
            "secret_pin",
            "secret_token",
            "1234",
            "s3cr3t-low-entropy-value",
            "deep",
            "password",
            "hunter2",
        ):
            self.assertNotIn(secret_material, raw)

        # The proof itself is compact base64/integers and contains no field
        # names or value preimages.
        proof_raw = json.dumps(view.to_dict()["proof"], separators=(",", ":"))
        self.assertNotIn("secret_pin", proof_raw)
        self.assertNotIn("hunter2", proof_raw)

    def test_nested_key_reorder_still_verifies(self):
        fields = {"outer": {"z": [1, 2], "a": {"y": 1, "x": 2}}, "top": 3}
        disclosure = Disclosure.issue(fields, self.signer)
        view = disclosure.select(["outer"])
        data = view.to_dict()

        # Reorder nested mapping keys in the forwarded representation.
        nested = data["fields"]["outer"]["a"]
        data["fields"]["outer"]["a"] = {k: nested[k] for k in reversed(list(nested))}

        reopened = Disclosure.from_dict(json.loads(json.dumps(data)))
        self.assertEqual(
            reopened.verify([self.key]), {"outer": {"z": [1, 2], "a": {"x": 2, "y": 1}}}
        )

    def test_json_round_trip_preserves_types_and_unicode(self):
        fields = {
            "unicode": "café ☃ \U0001f600",
            "control": "line1\nline2\ttab",
            "bigint": 2**128,
            "nested": {"list": [1, "x", None, False, {"k": []}]},
        }
        view = Disclosure.issue(fields, self.signer).select(list(fields))
        data = json.loads(json.dumps(view.to_dict()))
        reopened = Disclosure.from_dict(data)
        self.assertEqual(reopened.verify([self.key]), fields)


class TestDisclosureFromDictBadFormat(unittest.TestCase):
    """Malformed dictionary input must raise ValueError."""

    @classmethod
    def setUpClass(cls):
        cls.signer = _ed25519_signer()
        cls.valid = Disclosure.issue({"a": 1}, cls.signer).select(["a"]).to_dict()

    def _expect_value_error(self, data):
        with self.assertRaises(ValueError):
            Disclosure.from_dict(data)

    def test_non_dict_inputs(self):
        for data in (None, [], "disclosure", 42, True):
            self._expect_value_error(data)

    def test_missing_keys(self):
        self._expect_value_error({})
        self._expect_value_error({"statement_id": "x"})
        self._expect_value_error({"statement_id": "x", "fields": {"a": 1}})
        self._expect_value_error(
            {"statement_id": "x", "fields": {"a": 1}, "proof": None}
        )

    def test_bad_statement_id(self):
        data = copy.deepcopy(self.valid)
        data["statement_id"] = ""
        self._expect_value_error(data)
        data = copy.deepcopy(self.valid)
        data["statement_id"] = 123
        self._expect_value_error(data)

    def test_bad_fields(self):
        data = copy.deepcopy(self.valid)
        data["fields"] = {}
        self._expect_value_error(data)
        data = copy.deepcopy(self.valid)
        data["fields"] = {"": 1}
        self._expect_value_error(data)
        data = copy.deepcopy(self.valid)
        data["fields"] = {"a": 1.5}
        self._expect_value_error(data)

    def test_bad_proof_structure(self):
        for proof in (
            [],
            ["sig"],
            ["sig", 1, []],
            ["not-base64!!", 1, [[0, "c2FsdA", []]]],
            ["c2ln", 1, []],
            ["c2ln", "count", [[0, "c2FsdA", []]]],
            ["c2ln", 1, [[-1, "c2FsdA", []]]],
            ["c2ln", 1, [[0, "c2FsdA", ["not-a-hash"]]]],
            ["c2ln", 1, [[0, "c2FsdA", ["aa"]]]],  # wrong hash length
            ["c2ln", 1, [[0, "c2FsdA", []], [1, "c2FsdA", ["aa"]]]],  # depth mismatch
        ):
            data = copy.deepcopy(self.valid)
            data["proof"] = proof
            self._expect_value_error(data)

    def test_proof_item_count_mismatch(self):
        data = copy.deepcopy(self.valid)
        # One visible field but two proof items.
        item = copy.deepcopy(data["proof"][2][0])
        data["proof"][2] = [item, item]
        self._expect_value_error(data)


class TestDisclosureVerify(unittest.TestCase):
    """Verification authentication and tamper resistance."""

    @classmethod
    def setUpClass(cls):
        cls.signer = _ed25519_signer()
        cls.key = cls.signer.public_key
        cls.other_signer = CryptoSigner.generate_ed25519()
        cls.other_key = cls.other_signer.public_key

    def _issue_view(self, fields=None, names=None, signer=None):
        signer = signer or self.signer
        if fields is None:
            fields = {"a": 1, "b": "two", "c": True}
        disclosure = Disclosure.issue(fields, signer)
        if names is None:
            names = [next(iter(fields))]
        return disclosure.select(names)

    def test_verify_returns_fields_and_is_repeatable(self):
        view = self._issue_view({"a": 1, "b": "two"}, ["a"])
        first = view.verify([self.key])
        second = view.verify([self.key])
        self.assertEqual(first, {"a": 1})
        self.assertEqual(second, {"a": 1})

    def test_returned_fields_mutation_does_not_affect_view(self):
        view = self._issue_view({"a": {"nested": [1, 2]}}, ["a"])
        returned = view.verify([self.key])
        returned["a"]["nested"].append(3)
        returned["new"] = "x"
        self.assertEqual(view.verify([self.key]), {"a": {"nested": [1, 2]}})

    def test_verify_with_key_list_and_unknown_key(self):
        view = self._issue_view()
        # Trusted list containing the signing key among others.
        self.assertEqual(view.verify([self.other_key, self.key]), {"a": 1})
        # Only an unrelated trusted key -> VerificationError.
        with self.assertRaises(VerificationError):
            view.verify([self.other_key])
        # Empty key list -> VerificationError.
        with self.assertRaises(VerificationError):
            view.verify([])

    def test_tampered_value_rejected(self):
        view = self._issue_view({"a": 1, "b": 2}, ["a"])
        data = view.to_dict()
        data["fields"]["a"] = 999
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data).verify([self.key])

    def test_tampered_nested_value_rejected(self):
        view = self._issue_view({"a": {"x": [1, 2]}}, ["a"])
        data = view.to_dict()
        data["fields"]["a"]["x"][0] = 999
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data).verify([self.key])

    def test_renamed_key_rejected(self):
        view = self._issue_view({"a": 1}, ["a"])
        data = view.to_dict()
        data["fields"]["renamed"] = data["fields"].pop("a")
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data).verify([self.key])

    def test_cross_statement_proof_move_rejected_even_same_signer(self):
        fields = {"a": 1, "b": 2, "secret": "low-entropy"}
        disclosure_a = Disclosure.issue(fields, self.signer)
        disclosure_b = Disclosure.issue(fields, self.signer)

        view_a = disclosure_a.select(["a"])
        view_b = disclosure_b.select(["a"])
        data_a = view_a.to_dict()
        data_b = view_b.to_dict()

        # Move A's verification material into B's forwarded dictionary.
        data_b["proof"] = copy.deepcopy(data_a["proof"])
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data_b).verify([self.key])

        # Moving the other direction is rejected too.
        data_a["proof"] = copy.deepcopy(view_b.to_dict()["proof"])
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data_a).verify([self.key])

    def test_proof_from_other_signer_rejected(self):
        disclosure = Disclosure.issue({"a": 1}, self.signer)
        data = disclosure.select(["a"]).to_dict()
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data).verify([self.other_key])

    def test_verify_multiple_visible_fields_all_authenticated(self):
        fields = {f"k{i}": i for i in range(16)}
        view = Disclosure.issue(fields, self.signer).select(["k0", "k7", "k15"])
        self.assertEqual(view.verify([self.key]), {"k0": 0, "k7": 7, "k15": 15})

        data = view.to_dict()
        # Tamper one of several visible fields.
        data["fields"]["k7"] = 777
        with self.assertRaises(VerificationError):
            Disclosure.from_dict(data).verify([self.key])


if __name__ == "__main__":
    unittest.main()
