"""
<Program Name>
  formats.py

<Author>
  Geremy Condra
  Vladimir Diaz <vladimir.v.diaz@gmail.com>

<Started>
  Refactored April 30, 2012. -vladimir.v.diaz

<Copyright>
  2008-2011 The Tor Project, Inc
  2012-2016 New York University and the TUF contributors
  2016-2021 Securesystemslib contributors
  See LICENSE for licensing information.

<Purpose>
  Implements canonical json (OLPC) encoder.

"""

from typing import Callable, Optional, Union

from securesystemslib import exceptions

# Highest C0 control code point that must be escaped as \u00XX.
_CONTROL_CHAR_MAX = 0x20
# Unicode lone-surrogate code point range (UTF-16 surrogate halves).
_SURROGATE_MIN = 0xD800
_SURROGATE_MAX = 0xDFFF


def _canonical_string_encoder(string: str) -> str:
    """
    <Purpose>
      Encode 'string' to canonical string format. By using the escape sequence ('\')
      which is mandatory to use for quote and backslash.
      backslash: \\ translates to \\\\
      quote: \" translates to \\".

    <Arguments>
      string:
        The string to encode.

    <Exceptions>
      None.

    <Side Effects>
      None.

    <Returns>
      A string with the canonical-encoded 'string' embedded.
    """
    string = '"{}"'.format(string.replace("\\", "\\\\").replace('"', '\\"'))

    return string


def _strict_canonical_string_encoder(string: str) -> str:
    """Encode 'string' as a compact, round-trippable JSON string.

    Unlike the legacy canonical encoder, every character that must be escaped
    per RFC 8259 (quote, backslash and U+0000..U+001F control characters) is
    escaped, so the result is valid JSON that ``json.loads`` restores exactly.
    Other Unicode characters are emitted verbatim, which keeps the output
    compact and makes the result UTF-8 encodable.

    Raises:
      securesystemslib.exceptions.FormatError: If 'string' contains a Unicode
        lone surrogate (U+D800..U+DFFF), which cannot be encoded as UTF-8.
    """
    encoded = ['"']
    for char in string:
        code_point = ord(char)
        if char == '"':
            encoded.append('\\"')
        elif char == "\\":
            encoded.append("\\\\")
        elif char == "\b":
            encoded.append("\\b")
        elif char == "\f":
            encoded.append("\\f")
        elif char == "\n":
            encoded.append("\\n")
        elif char == "\r":
            encoded.append("\\r")
        elif char == "\t":
            encoded.append("\\t")
        elif code_point < _CONTROL_CHAR_MAX:
            encoded.append(f"\\u{code_point:04x}")
        elif _SURROGATE_MIN <= code_point <= _SURROGATE_MAX:
            raise exceptions.FormatError(
                "Cannot encode Unicode lone surrogate in canonical JSON"
            )
        else:
            encoded.append(char)
    encoded.append('"')
    return "".join(encoded)


def _encode_canonical_dict(
    object: dict,
    output_function: Callable,
    string_encoder: Callable[[str], str],
    strict_json: bool,
) -> None:
    """Encode a dict with lexicographically sorted keys."""
    output_function("{")
    if len(object):
        items = sorted(object.items())
        for key, value in items[:-1]:
            if strict_json and not isinstance(key, str):
                raise exceptions.FormatError(
                    "Canonical JSON object keys must be strings, got " + repr(key)
                )
            output_function(string_encoder(key))
            output_function(":")
            _encode_canonical(value, output_function, strict_json)
            output_function(",")
        key, value = items[-1]
        if strict_json and not isinstance(key, str):
            raise exceptions.FormatError(
                "Canonical JSON object keys must be strings, got " + repr(key)
            )
        output_function(string_encoder(key))
        output_function(":")
        _encode_canonical(value, output_function, strict_json)
    output_function("}")


def _encode_canonical(
    object: Union[bool, None, str, int, tuple, list, dict],
    output_function: Callable,
    strict_json: bool = False,
) -> None:
    # Helper for encode_canonical.  Older versions of json.encoder don't
    # even let us replace the separators.

    string_encoder = (
        _strict_canonical_string_encoder if strict_json else _canonical_string_encoder
    )

    if isinstance(object, str):
        output_function(string_encoder(object))
    elif object is True:
        output_function("true")
    elif object is False:
        output_function("false")
    elif object is None:
        output_function("null")
    elif isinstance(object, int):
        output_function(str(object))
    elif isinstance(object, (tuple, list)):
        output_function("[")
        if len(object):
            for item in object[:-1]:
                _encode_canonical(item, output_function, strict_json)
                output_function(",")
            _encode_canonical(object[-1], output_function, strict_json)
        output_function("]")
    elif isinstance(object, dict):
        _encode_canonical_dict(object, output_function, string_encoder, strict_json)
    else:
        raise exceptions.FormatError("I cannot encode " + repr(object))


def encode_canonical(
    object: Union[bool, None, str, int, tuple, list, dict],
    output_function: Optional[Union[Callable, bool]] = None,
    strict_json: bool = False,
) -> Union[str, None]:
    """
    <Purpose>
      Encoding an object so that it is always has the same string format
      independent of the original format. This allows to compute always the same hash
      or signature for that object.

      Encode 'object' in canonical JSON form, as specified at
      http://wiki.laptop.org/go/Canonical_JSON .  It's a restricted
      dialect of JSON in which keys are always lexically sorted,
      there is no whitespace, floats aren't allowed, and only quote
      and backslash get escaped.  The result is encoded in UTF-8,
      and the resulting bits are passed to output_function (if provided),
      or joined into a string and returned.

      Note: This function should be called prior to computing the hash or
      signature of a JSON object in securesystemslib.  For example, generating a
      signature of a signing role object such as 'ROOT_SCHEMA' is required to
      ensure repeatable hashes are generated across different json module
      versions and platforms.  Code elsewhere is free to dump JSON objects in any
      format they wish (e.g., utilizing indentation and single quotes around
      object keys).  These objects are only required to be in "canonical JSON"
      format when their hashes or signatures are needed.

      When 'strict_json' is True, the encoder additionally produces compact
      JSON text that round-trips the original values and their JSON types via
      ``json.loads``: all JSON control characters are escaped, object keys
      must be strings, and Unicode lone surrogates are rejected.  The returned
      string is guaranteed to be encodable as UTF-8.  This mode is used by
      :class:`securesystemslib.dsse.Disclosure` so that signing and verification
      agree on a single, type-preserving encoding of field values.  The default
      (``strict_json=False``) preserves the historical OLPC canonical encoding.

      >>> encode_canonical("")
      '""'
      >>> encode_canonical([1, 2, 3])
      '[1,2,3]'
      >>> encode_canonical([])
      '[]'
      >>> encode_canonical({"A": [99]})
      '{"A":[99]}'
      >>> encode_canonical({"x" : 3, "y" : 2})
      '{"x":3,"y":2}'
      >>> encode_canonical({"b": 1, "a": "x"}, strict_json=True)
      '{"a":"x","b":1}'

    <Arguments>
      object:
        The object to be encoded.

      output_function:
        The result will be passed as arguments to 'output_function'
        (e.g., output_function('result')).  A boolean may be passed as the
        second positional argument as a shorthand for 'strict_json'.

      strict_json:
        Use the strict, round-trippable JSON encoding described above.

    <Exceptions>
      securesystemslib.exceptions.FormatError, if 'object' cannot be encoded,
      contains an unsupported value or a Unicode lone surrogate, or
      'output_function' is not callable.

    <Side Effects>
      The results are fed to 'output_function()' if 'output_function' is set.

    <Returns>
      A string representing the 'object' encoded in canonical JSON form.
    """

    # Shorthand for encode_canonical(object, True) -> strict JSON encoding.
    if isinstance(output_function, bool):
        strict_json = output_function
        output_function = None

    result: Union[None, list] = None
    # If 'output_function' is unset, treat it as
    # appending to a list.
    if output_function is None:
        result = []
        output_function = result.append

    try:
        _encode_canonical(object, output_function, strict_json)

    except (TypeError, exceptions.FormatError) as e:
        message: str = "Could not encode " + repr(object) + ": " + str(e)
        raise exceptions.FormatError(message) from e

    # Return the encoded 'object' as a string.
    # Note: Implies 'output_function' is None,
    # otherwise results are sent to 'output_function'.
    if result is not None:
        return "".join(result)
    return None
