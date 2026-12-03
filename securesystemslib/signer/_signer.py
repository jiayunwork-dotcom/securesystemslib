"""Signer interface"""

from __future__ import annotations

import logging
from abc import ABCMeta, abstractmethod
from typing import Callable

from securesystemslib._release import promotion_message
from securesystemslib.signer._key import Key
from securesystemslib.signer._signature import Signature

logger = logging.getLogger(__name__)

# NOTE Signer dispatch table is defined here so it's usable by Signer,
# but is populated in __init__.py (and can be appended by users).
SIGNER_FOR_URI_SCHEME: dict[str, type] = {}
"""Signer dispatch table for ``Signer.from_priv_key()``

See ``securesystemslib.signer.SIGNER_FOR_URI_SCHEME`` for default URI schemes,
and how to register custom implementations.
"""

# SecretsHandler is a function the calling code can provide to Signer:
# SecretsHandler will be called if Signer needs additional secrets.
# The argument is the name of the secret ("PIN", "passphrase", etc).
# Return value is the secret string.
SecretsHandler = Callable[[str], str]


class Signer(metaclass=ABCMeta):
    """Signer interface that supports multiple signing implementations.

    Usage example::

        signer = Signer.from_priv_key_uri(uri, pub_key)
        sig = signer.sign(b"data")

    Note that signer implementations may raise errors (during both
    ``Signer.from_priv_key_uri()`` and ``Signer.sign()``) that are not
    documented here: examples could include network errors or file read errors.
    Applications should use generic try-except here if unexpected raises are
    not an option.

    See ``SIGNER_FOR_URI_SCHEME`` for supported private key URI schemes.

    Interactive applications may also define a secrets handler that allows
    asking for user secrets if they are needed::

        from getpass import getpass

        def sec_handler(secret_name:str) -> str:
            return getpass(f"Enter {secret_name}: ")

        signer = Signer.from_priv_key_uri(uri, pub_key, sec_handler)

    Applications can provide their own Signer and Key implementations::

        from securesystemslib.signer import Signer, SIGNER_FOR_URI_SCHEME
        from mylib import MySigner

        SIGNER_FOR_URI_SCHEME[MySigner.MY_SCHEME] = MySigner

    This way the application code using signer API continues to work with
    default signers but now also uses the custom signer when the proper URI is
    used.
    """

    @abstractmethod
    def sign(self, payload: bytes) -> Signature:
        """Signs a given payload by the key assigned to the Signer instance.

        Arguments:
            payload: The bytes to be signed.

        Returns:
            Returns a "Signature" class instance.
        """
        raise NotImplementedError  # pragma: no cover

    def sign_promotion(
        self,
        scope: str,
        name: str,
        token: str,
        expected: int,
        sha256: str,
    ) -> Signature:
        """Sign a dedicated ReleaseStore promotion approval.

        The five release fields are canonically encoded (see
        :func:`securesystemslib._release.promotion_message`) and signed with
        the regular :meth:`sign` implementation, so this works with every
        existing and custom ``Signer`` (local PEM keys, KMS, HSM, ...).

        The returned :class:`Signature` is passed to
        :meth:`securesystemslib.storage.ReleaseStore.promote` together with
        the same ``name``, ``token`` and ``expected`` values.

        Arguments:
            scope: Non-empty ASCII release scope identifier.
            name: Artifact name matching ``[A-Za-z0-9][A-Za-z0-9._-]*``.
            token: Token returned by ``ReleaseStore.stage`` for the pending
                review version.
            expected: Non-negative revision currently in use (the value
                returned by ``ReleaseStore.revision`` before promotion).
            sha256: 64-character lowercase hex SHA-256 digest of the exact
                pending review bytes.

        Raises:
            ValueError: If any of the five signing parameters is malformed.
            Other signer-specific errors: Any error raised by :meth:`sign`.

        Returns:
            A Signature over the canonical promotion statement.
        """
        message = promotion_message(scope, name, token, expected, sha256)
        return self.sign(message)

    @classmethod
    @abstractmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> Signer:
        """Factory constructor for a given private key URI

        Returns a specific Signer instance based on the private key URI and the
        supported uri schemes listed in ``SIGNER_FOR_URI_SCHEME``.

        Args:
            priv_key_uri: URI that identifies the private key
            public_key: Key that is the public portion of this private key
            secrets_handler: Optional function that may be called if the
                signer needs additional secrets (like a PIN or passphrase).
                secrets_handler should return the requested secret string.

        Raises:
            ValueError: Incorrect arguments
            Other Signer-specific errors: These could include OSErrors for
                reading files or network errors for connecting to a KMS.
        """

        scheme, _, _ = priv_key_uri.partition(":")
        if scheme not in SIGNER_FOR_URI_SCHEME:
            raise ValueError(f"Unsupported private key scheme {scheme}")

        signer = SIGNER_FOR_URI_SCHEME[scheme]
        return signer.from_priv_key_uri(priv_key_uri, public_key, secrets_handler)  # type: ignore

    @property
    @abstractmethod
    def public_key(self) -> Key:
        """
        Returns:
            Public key the signer is based off.
        """
        raise NotImplementedError


def sign_promotion(  # noqa: PLR0913 - functional wrapper mirrors the method
    signer: Signer,
    scope: str,
    name: str,
    token: str,
    expected: int,
    sha256: str,
) -> Signature:
    """Functional wrapper for :meth:`Signer.sign_promotion`.

    Allows the promotion approval to be created as
    ``securesystemslib.signer.sign_promotion(signer, scope, name, token,
    expected, sha256)``; the method form
    ``signer.sign_promotion(scope, name, token, expected, sha256)`` is the
    primary API.
    """
    return signer.sign_promotion(scope, name, token, expected, sha256)
