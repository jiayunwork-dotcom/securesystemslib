"""Signer implementation for pyca/cryptography signing."""

from __future__ import annotations

import io
import logging
import os
import stat
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from typing import Iterator
from urllib import parse

from securesystemslib.exceptions import (
    StorageError,
    UnsupportedLibraryError,
)
from securesystemslib.signer._key import Key, SSlibKey
from securesystemslib.signer._signature import Signature
from securesystemslib.signer._signer import SecretsHandler, Signer
from securesystemslib.storage import FilesystemBackend

CRYPTO_IMPORT_ERROR = None
try:
    from cryptography.exceptions import InvalidKey, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.ec import (
        ECDSA,
        SECP256R1,
        EllipticCurvePrivateKey,
    )
    from cryptography.hazmat.primitives.asymmetric.ec import (
        generate_private_key as generate_ec_private_key,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.padding import (
        MGF1,
        PSS,
        PKCS1v15,
    )
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        AsymmetricPadding,
        RSAPrivateKey,
    )
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        generate_private_key as generate_rsa_private_key,
    )
    from cryptography.hazmat.primitives.asymmetric.types import (
        PrivateKeyTypes,
        PublicKeyTypes,
    )
    from cryptography.hazmat.primitives.hashes import (
        SHA256,
        HashAlgorithm,
    )
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
        load_pem_private_key,
        load_pem_public_key,
    )

    from securesystemslib.signer._crypto_utils import get_hash_algorithm

except ImportError:
    CRYPTO_IMPORT_ERROR = "'pyca/cryptography' library required"

# fcntl is only available on POSIX platforms. The passphrase rotation feature
# is specified for Linux local files and uses flock(2) to coordinate concurrent
# rotations of the same path across processes.
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# Name passed to the SecretsHandler when a passphrase is required. This is the
# protocol secret identifier, not a credential itself.
PASSPHRASE_SECRET_NAME = "passphrase"  # noqa: S105

# PEM markers that identify an encrypted private key. The primary case is the
# encrypted PKCS#8 EncryptedPrivateKeyInfo envelope ("ENCRYPTED PRIVATE KEY").
# The "Proc-Type" header additionally covers legacy encrypted PEM (PKCS#1/SEC1).
_ENCRYPTED_PEM_MARKERS = (
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"Proc-Type: 4,ENCRYPTED",
)


@dataclass
class _RSASignArgs:
    padding: AsymmetricPadding
    hash_algo: HashAlgorithm


@dataclass
class _ECDSASignArgs:
    sig_algo: ECDSA


@dataclass
class _NoSignArgs:
    pass


# for backwards compat: use when spec-deprecated keytype ecdsa-sha2-nistp256
# should be accepted in addition to "ecdsa"
_ECDSA_KEYTYPES = ["ecdsa", "ecdsa-sha2-nistp256"]


def _get_rsa_padding(name: str, hash_algorithm: HashAlgorithm) -> AsymmetricPadding:
    """Helper to return rsa signature padding for name."""
    padding: AsymmetricPadding
    if name == "pss":
        padding = PSS(mgf=MGF1(hash_algorithm), salt_length=PSS.DIGEST_LENGTH)

    if name == "pkcs1v15":
        padding = PKCS1v15()

    return padding


def _pem_is_encrypted(private_pem: bytes) -> bool:
    """Return whether ``private_pem`` is an encrypted PEM private key."""
    return any(marker in private_pem for marker in _ENCRYPTED_PEM_MARKERS)


def _validate_passphrase(passphrase: object, argument_name: str) -> bytes:
    """Validate a passphrase argument and return its UTF-8 encoding.

    Passphrases must be non-empty ``str`` instances (``bytes`` and other types
    are rejected). The UTF-8 encoding is returned for use with pyca/cryptography.

    Raises:
        ValueError: if the passphrase is not a non-empty string or cannot be
            encoded as UTF-8.
    """
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError(f"{argument_name} must be a non-empty string")
    try:
        return passphrase.encode("utf-8")
    except UnicodeEncodeError as e:
        raise ValueError(f"{argument_name} must be valid UTF-8") from e


def _load_encrypted_private_key(
    private_pem: bytes, passphrase: bytes
) -> PrivateKeyTypes:
    """Decrypt and parse an encrypted PEM private key.

    Any failure (wrong passphrase, corrupted data, unsupported encryption) is
    normalized to ``ValueError`` as required by the caller-facing API.
    """
    try:
        return load_pem_private_key(private_pem, passphrase)
    except (ValueError, TypeError, InvalidKey, UnsupportedAlgorithm) as e:
        raise ValueError("failed to decrypt or parse encrypted private key") from e


def _public_key_matches_private(
    private_key: PrivateKeyTypes, public_key: SSlibKey
) -> bool:
    """Check that the public key material in ``public_key`` matches the private key."""
    try:
        public_value = public_key.keyval["public"]
        expected_public_key: PublicKeyTypes
        # SSlibKey encodes Ed25519 public keys as raw hex, but accept a PEM
        # SubjectPublicKeyInfo string as well.
        if public_key.keytype == "ed25519" and not public_value.lstrip().startswith(
            "-----"
        ):
            expected_public_key = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(public_value)
            )
        else:
            expected_public_key = load_pem_public_key(public_value.encode("utf-8"))

        private_public_der = private_key.public_key().public_bytes(
            encoding=Encoding.DER,
            format=PublicFormat.SubjectPublicKeyInfo,
        )
        expected_public_der = expected_public_key.public_bytes(
            encoding=Encoding.DER,
            format=PublicFormat.SubjectPublicKeyInfo,
        )
    except Exception:
        # Malformed public key material or an incompatible key type is a mismatch.
        return False

    return private_public_der == expected_public_der


def _ensure_public_key_matches(
    private_key: PrivateKeyTypes, public_key: SSlibKey
) -> None:
    """Raise ``ValueError`` if ``public_key`` is not the private key's public part."""
    if not _public_key_matches_private(private_key, public_key):
        raise ValueError(
            "public key material does not match the private key in the PEM file"
        )


def _file_version_token(st: os.stat_result) -> tuple[int, int, int, int]:
    """Return a token that changes whenever a path's file version is replaced.

    The device/inode pair identifies the inode (an atomic replace installs a
    fresh inode), and mtime/size add defense against inode reuse.
    """
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


@contextmanager
def _path_rotation_lock(lock_path: str) -> Iterator[None]:
    """Exclusive cross-process advisory lock for rotating one file path.

    The lock file is a stable sibling of the rotated file: unlike locking the
    target itself, its inode is not replaced by the atomic rename performed by
    ``FilesystemBackend.put()``.
    """
    if fcntl is None:  # pragma: no cover - Linux is required for this feature
        raise UnsupportedLibraryError("fcntl is required to rotate private keys")

    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, stat.S_IRUSR | stat.S_IWUSR)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _storage_error_as_oserror(exc: StorageError, path: str) -> OSError:
    """Translate a storage backend error wrapping a filesystem OSError to OSError."""
    cause = exc.__cause__ or exc.__context__
    if isinstance(cause, OSError):
        return cause
    return OSError(f"I/O error while rotating private key file {path}: {exc}")


class CryptoSigner(Signer):
    """PYCA/cryptography Signer implementations.

    A CryptoSigner can be created from:

        a. private key file -- see ``Signer.from_priv_key_uri()``

          This is the generic (not CryptoSigner specific) way to
          create a signer: use this when you already have a private
          key  (and a private key URI) you can use.

        b. newly generated key pair -- see ``CryptoSigner.generate_*()``

          Use this when you need a brand new private key pair.

        c. existing pyca/cryptography private key object -- ``CryptoSigner()``

          Use this if you need a brand new private key pair and option
          b is not flexible enough for your case.
    """

    SCHEME = "file2"
    PREFIX_ENV_VAR = "CRYPTO_SIGNER_PATH_PREFIX"

    def __init__(
        self,
        private_key: PrivateKeyTypes,
        public_key: SSlibKey | None = None,
    ):
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if public_key is None:
            public_key = SSlibKey.from_crypto(private_key.public_key())

        self._private_key: PrivateKeyTypes
        self._sign_args: _RSASignArgs | _ECDSASignArgs | _NoSignArgs

        if public_key.keytype == "rsa" and public_key.scheme in [
            "rsassa-pss-sha224",
            "rsassa-pss-sha256",
            "rsassa-pss-sha384",
            "rsassa-pss-sha512",
            "rsa-pkcs1v15-sha224",
            "rsa-pkcs1v15-sha256",
            "rsa-pkcs1v15-sha384",
            "rsa-pkcs1v15-sha512",
        ]:
            if not isinstance(private_key, RSAPrivateKey):
                raise ValueError(f"invalid rsa key: {type(private_key)}")

            hash_name = public_key.get_hash_algorithm_name()
            hash_algo = get_hash_algorithm(hash_name)

            padding_name = public_key.get_padding_name()
            padding = _get_rsa_padding(padding_name, hash_algo)

            self._sign_args = _RSASignArgs(padding, hash_algo)
            self._private_key = private_key

        elif (
            public_key.keytype in _ECDSA_KEYTYPES
            and public_key.scheme == "ecdsa-sha2-nistp256"
        ):
            if not isinstance(private_key, EllipticCurvePrivateKey):
                raise ValueError(f"invalid ecdsa key: {type(private_key)}")

            signature_algorithm = ECDSA(SHA256())
            self._sign_args = _ECDSASignArgs(signature_algorithm)
            self._private_key = private_key

        elif public_key.keytype == "ed25519" and public_key.scheme == "ed25519":
            if not isinstance(private_key, Ed25519PrivateKey):
                raise ValueError(f"invalid ed25519 key: {type(private_key)}")

            self._sign_args = _NoSignArgs()
            self._private_key = private_key

        else:
            raise ValueError(
                f"unsupported public key {public_key.keytype}/{public_key.scheme}"
            )

        self._public_key = public_key
        # Signers loaded from an encrypted PEM must not expose the unencrypted
        # PKCS#8 serialization via the legacy private_bytes property.
        self._private_bytes_locked = False

    @property
    def public_key(self) -> SSlibKey:
        return self._public_key

    @property
    def private_bytes(self) -> bytes:
        """Return the PEM encoded PKCS8 format private key as bytes

        The return value can be used as file content when a Signer is loaded with
        `Signer.from_priv_key_uri('file2:<FILEPATH>')`.

        Raises:
            ValueError: if this signer was imported from an encrypted PEM file,
                in which case exporting the unencrypted private key is refused.
        """
        if self._private_bytes_locked:
            raise ValueError(
                "cannot export private key bytes for a signer loaded from an "
                "encrypted PEM file"
            )
        return self._private_key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> CryptoSigner:
        """Constructor for Signer to call

        Please refer to Signer.from_priv_key_uri() documentation.

        NOTE: pyca/cryptography is used to deserialize the key data. The
        expected (and tested) encoding/format is PEM/PKCS8. Other formats may
        but are not guaranteed to work.

        URI has the format "file2:<PATH>", where PATH is a filesystem path to the
        private key file. If CRYPTO_SIGNER_PATH_PREFIX environment variable
        is set, the private key will be read from
        ``CRYPTO_SIGNER_PATH_PREFIX + <SEPARATOR> + PATH``. The purpose of this
        is to allow PATH to only encode an identifier (e.g. filename) while allowing
        the signing system to store the private keys whereever it wants at runtime.

        Encrypted PEM private keys (e.g. encrypted PKCS#8 "ENCRYPTED PRIVATE
        KEY") are supported: the file bytes are read first, and then
        ``secrets_handler("passphrase")`` is called exactly once. The returned
        non-empty string is encoded as UTF-8 and used to decrypt the bytes that
        were read before the callback (so a file replacement during the
        callback does not affect the imported key). A signer created from an
        encrypted file can ``sign()`` but its ``private_bytes`` property raises
        ``ValueError``. Unencrypted files are imported as before and the
        secrets handler is never called.

        Additionally raises:
            UnsupportedLibraryError: pyca/cryptography not installed
            OSError: file cannot be read
            ValueError: various errors passed arguments, missing/invalid
                passphrase callback result, decryption failure, or public key
                material mismatch
            Exception: any exception raised by ``secrets_handler`` propagates
                unchanged

        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if not isinstance(public_key, SSlibKey):
            raise ValueError(f"Expected SSlibKey for {priv_key_uri}")

        uri = parse.urlparse(priv_key_uri)

        if uri.scheme != cls.SCHEME:
            raise ValueError(f"CryptoSigner does not support {priv_key_uri}")

        prefix = os.environ.get(cls.PREFIX_ENV_VAR)
        path = os.path.join(prefix, uri.path) if prefix else uri.path

        # Read the complete key bytes before any callback. The bytes captured
        # here are the only key material used, even if the file is replaced
        # while the secrets handler is running.
        try:
            with open(path, "rb") as f:
                private_pem = f.read()
        except FileNotFoundError as e:
            raise FileNotFoundError(
                f"Private key not found in '{path}' (with ",
                f"{cls.PREFIX_ENV_VAR}: {prefix}, path: {uri.path})",
            ) from e

        if not _pem_is_encrypted(private_pem):
            # Unencrypted key: preserve the historical behavior exactly.
            private_key = load_pem_private_key(private_pem, None)
            return cls(private_key, public_key)

        if not callable(secrets_handler):
            raise ValueError(
                "Encrypted private key requires a secrets_handler callable "
                "that returns the passphrase"
            )

        # Call the handler exactly once. Do not catch exceptions here: handler
        # errors must propagate to the caller unchanged.
        passphrase = secrets_handler(PASSPHRASE_SECRET_NAME)
        passphrase_bytes = _validate_passphrase(passphrase, PASSPHRASE_SECRET_NAME)

        private_key = _load_encrypted_private_key(private_pem, passphrase_bytes)
        _ensure_public_key_matches(private_key, public_key)

        signer = cls(private_key, public_key)
        signer._private_bytes_locked = True
        return signer

    @staticmethod
    def rewrap_private_file(
        path: str | os.PathLike[str],
        public_key: Key,
        *,
        old_passphrase: str,
        new_passphrase: str,
    ) -> None:
        """Re-encrypt an encrypted PKCS#8 PEM private key file in place.

        The private key is decrypted with ``old_passphrase`` (UTF-8), its
        public key material is checked against ``public_key``, and the same
        private key is written back to ``path`` as an encrypted PKCS#8 PEM
        using ``new_passphrase`` (UTF-8). The write goes through
        ``FilesystemBackend.put(..., restrict=True)`` (atomic temp-file plus
        rename, final mode ``0o600``); no plaintext private key is ever
        written to disk.

        Concurrent rotations of the same path are coordinated with a
        cross-process lock and a file-version check: at most one concurrent
        rotation succeeds. A caller that finds the file version was replaced
        by another rotation raises ``ValueError`` and does not modify the file.

        Args:
            path: Absolute path to an existing regular file on a local Linux
                filesystem containing the encrypted PEM private key.
            public_key: Public key that must match the private key in the file.
            old_passphrase: Current non-empty passphrase (a ``str``).
            new_passphrase: New non-empty passphrase (a ``str``), must differ
                from ``old_passphrase``.

        Returns:
            ``None`` on success.

        Raises:
            UnsupportedLibraryError: pyca/cryptography or fcntl unavailable.
            ValueError: Invalid passphrase arguments, path is not an absolute
                existing regular file, the file is not encrypted, the old
                passphrase cannot decrypt the key, the public key material does
                not match, or the file version was replaced by another
                rotation before this call could write.
            OSError: A filesystem I/O error occurs while reading, locking, or
                writing the file. A failed call leaves the original file
                unchanged.
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if not isinstance(public_key, SSlibKey):
            raise ValueError(f"Expected SSlibKey for {path}")

        old_passphrase_bytes = _validate_passphrase(old_passphrase, "old_passphrase")
        new_passphrase_bytes = _validate_passphrase(new_passphrase, "new_passphrase")
        if old_passphrase == new_passphrase:
            raise ValueError("new_passphrase must be different from old_passphrase")

        if isinstance(path, os.PathLike):
            path = os.fspath(path)
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("path must be an absolute filesystem path")

        # Validate the target exists and is a regular file. Let OSError
        # (e.g. FileNotFoundError, PermissionError) propagate as OSError.
        initial_stat = os.stat(path)
        if not stat.S_ISREG(initial_stat.st_mode):
            raise ValueError(f"path is not a regular file: {path}")

        # Version observed before contending for the rotation lock. A rotation
        # that completed (or a replacement) before we acquire the lock changes
        # the token and makes this call fail with a version conflict.
        expected_version = _file_version_token(initial_stat)

        backend = FilesystemBackend()
        lock_path = f"{path}.lock"

        with _path_rotation_lock(lock_path):
            current_stat = os.stat(path)
            current_version = _file_version_token(current_stat)
            if current_version != expected_version:
                raise ValueError(
                    f"private key file {path} was replaced by another rotation"
                )

            try:
                with backend.get(path) as key_file:
                    private_pem = key_file.read()
            except StorageError as exc:
                raise _storage_error_as_oserror(exc, path) from exc

            if not _pem_is_encrypted(private_pem):
                raise ValueError(f"private key file is not encrypted: {path}")

            private_key = _load_encrypted_private_key(private_pem, old_passphrase_bytes)
            _ensure_public_key_matches(private_key, public_key)

            # Re-serialize the SAME private key as encrypted PKCS#8 PEM with the
            # new passphrase. This bytes object is encrypted only.
            new_private_pem = private_key.private_bytes(
                encoding=Encoding.PEM,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=BestAvailableEncryption(new_passphrase_bytes),
            )

            # Guard against a replacement made by a process that does not take
            # the rotation lock between our version check and the atomic put.
            pre_write_stat = os.stat(path)
            if _file_version_token(pre_write_stat) != current_version:
                raise ValueError(
                    f"private key file {path} was replaced by another rotation"
                )

            try:
                backend.put(io.BytesIO(new_private_pem), path, restrict=True)
            except StorageError as exc:
                # put() performs an atomic temp-file + rename, so the original
                # file is untouched on failure. Surface the underlying I/O error
                # as OSError as required by this API.
                raise _storage_error_as_oserror(exc, path) from exc

    @staticmethod
    def generate_ed25519(
        keyid: str | None = None,
    ) -> CryptoSigner:
        """Generate new key pair as "ed25519" signer.

        Args:
            keyid: Key identifier. If not passed, a default keyid is computed.

        Raises:
            UnsupportedLibraryError: pyca/cryptography not installed

        Returns:
            ED25519Signer
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        private_key = Ed25519PrivateKey.generate()
        public_key = SSlibKey.from_crypto(private_key.public_key(), keyid, "ed25519")
        return CryptoSigner(private_key, public_key)

    @staticmethod
    def generate_rsa(
        keyid: str | None = None,
        scheme: str | None = "rsassa-pss-sha256",
        size: int = 3072,
    ) -> CryptoSigner:
        """Generate new key pair as rsa signer.

        Args:
            keyid: Key identifier. If not passed, a default keyid is computed.
            scheme: RSA signing scheme. Default is "rsassa-pss-sha256".
            size: RSA key size in bits. Default is 3072.

        Raises:
            UnsupportedLibraryError: pyca/cryptography not installed

        Returns:
            RSASigner
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        private_key = generate_rsa_private_key(
            public_exponent=65537,
            key_size=size,
        )
        public_key = SSlibKey.from_crypto(private_key.public_key(), keyid, scheme)
        return CryptoSigner(private_key, public_key)

    @staticmethod
    def generate_ecdsa(
        keyid: str | None = None,
    ) -> CryptoSigner:
        """Generate new key pair as "ecdsa-sha2-nistp256" signer.

        Args:
            keyid: Key identifier. If not passed, a default keyid is computed.

        Raises:
            UnsupportedLibraryError: pyca/cryptography not installed

        Returns:
            ECDSASigner
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        private_key = generate_ec_private_key(SECP256R1())
        public_key = SSlibKey.from_crypto(
            private_key.public_key(), keyid, "ecdsa-sha2-nistp256"
        )
        return CryptoSigner(private_key, public_key)

    def sign(self, payload: bytes) -> Signature:
        sig = self._private_key.sign(payload, *astuple(self._sign_args))  # type: ignore
        return Signature(self.public_key.keyid, sig.hex())
