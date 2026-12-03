"""
<Program Name>
  storage.py

<Author>
  Joshua Lock <jlock@vmware.com>

<Started>
  April 9, 2020

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Provides an interface for filesystem interactions, StorageBackendInterface.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import threading
from abc import ABCMeta, abstractmethod
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any, BinaryIO

try:
    import fcntl as _fcntl_module
except ImportError:  # pragma: no cover - fcntl is available on POSIX only
    _fcntl_module = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.serialization import (
        load_pem_public_key,
    )
except ImportError:  # pragma: no cover - cryptography is optional
    load_pem_public_key = None  # type: ignore[assignment]

from securesystemslib import exceptions
from securesystemslib._release import (
    new_token,
    promotion_message,
    validate_artifact_name,
    validate_scope,
)
from securesystemslib.signer._key import Key, SSlibKey
from securesystemslib.signer._signature import Signature
from securesystemslib.signer._utils import compute_default_keyid

#: fcntl module on POSIX, ``None`` on platforms without fcntl (e.g. Windows).
#: Typed as Any so the POSIX-only lock path and the threading fallback both
#: type-check without mypy marking the fallback unreachable.
fcntl: Any = _fcntl_module

logger = logging.getLogger(__name__)

#: Compiled regular expression for raw hexadecimal Ed25519 public keys.
_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")

#: Chunk size used when copying or hashing artifact bytes.
_RELEASE_CHUNK_SIZE = 64 * 1024

#: Per-artifact file names and directory names inside a ReleaseStore root.
_RELEASE_STATE_FILENAME = "state.json"
_RELEASE_LOCK_FILENAME = "lock"
_RELEASE_REVISIONS_DIRNAME = "revisions"
_RELEASE_PENDING_DIRNAME = "pending"


class StorageBackendInterface(metaclass=ABCMeta):
    """
    <Purpose>
    Defines an interface for abstract storage operations which can be implemented
    for a variety of storage solutions, such as remote and local filesystems.
    """

    @abstractmethod
    @contextmanager
    def get(self, filepath: str) -> Iterator[BinaryIO]:
        """
        <Purpose>
          A context manager for 'with' statements that is used for retrieving files
          from a storage backend and cleans up the files upon exit.

            with storage_backend.get('/path/to/file') as file_object:
              # operations
            # file is now closed

        <Arguments>
          filepath:
            The full path of the file to be retrieved.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the file does not exist or is
          no accessible.

        <Returns>
          A ContextManager object that emits a file-like object for the file at
          'filepath'.
        """
        raise NotImplementedError  # pragma: no cover

    @abstractmethod
    def put(self, fileobj: IO, filepath: str, restrict: bool | None = False) -> None:
        """
        <Purpose>
          Store a file-like object in the storage backend.
          The file-like object is read from the beginning, not its current
          offset (if any).

        <Arguments>
          fileobj:
            The file-like object to be stored.

          filepath:
            The full path to the location where 'fileobj' will be stored.

          restrict:
            Whether the file should be created with restricted permissions.
            What counts as restricted is backend-specific. For a filesystem on a
            UNIX-like operating system, that may mean read/write permissions only
            for the user (octal mode 0o600). For a cloud storage system, that
            likely means Cloud provider specific ACL restrictions.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the file can not be stored.

        <Returns>
          None
        """
        raise NotImplementedError  # pragma: no cover

    @abstractmethod
    def remove(self, filepath: str) -> None:
        """
        <Purpose>
          Remove the file at 'filepath' from the storage.

        <Arguments>
          filepath:
            The full path to the file.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the file can not be removed.

        <Returns>
          None
        """
        raise NotImplementedError  # pragma: no cover

    @abstractmethod
    def getsize(self, filepath: str) -> int:
        """
        <Purpose>
          Retrieve the size, in bytes, of the file at 'filepath'.

        <Arguments>
          filepath:
            The full path to the file.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the file does not exist or is
          not accessible.

        <Returns>
          The size in bytes of the file at 'filepath'.
        """
        raise NotImplementedError  # pragma: no cover

    @abstractmethod
    def create_folder(self, filepath: str) -> None:
        """
        <Purpose>
          Create a folder at filepath and ensure all intermediate components of the
          path exist.
          Passing an empty string for filepath does nothing and does not raise an
          exception.

        <Arguments>
          filepath:
            The full path of the folder to be created.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the folder can not be
          created.

        <Returns>
          None
        """
        raise NotImplementedError  # pragma: no cover

    @abstractmethod
    def list_folder(self, filepath: str) -> list[str]:
        """
        <Purpose>
          List the contents of the folder at 'filepath'.

        <Arguments>
          filepath:
            The full path of the folder to be listed.

        <Exceptions>
          securesystemslib.exceptions.StorageError, if the file does not exist or is
          not accessible.

        <Returns>
          A list containing the names of the files in the folder. May be an empty
          list.
        """
        raise NotImplementedError  # pragma: no cover


class FilesystemBackend(StorageBackendInterface):
    """
    <Purpose>
      A concrete implementation of StorageBackendInterface which interacts with
      local filesystems using Python standard library functions.
    """

    # As FilesystemBackend is effectively a stateless wrapper around various
    # standard library operations, we only ever need a single instance of it.
    # That single instance is safe to be (re-)used by all callers. Therefore
    # implement the singleton pattern to avoid uneccesarily creating multiple
    # objects.
    _instance = None

    def __new__(cls, *args: Any, **kwargs: Any) -> FilesystemBackend:
        if cls._instance is None:
            cls._instance = object.__new__(cls, *args, **kwargs)
        return cls._instance

    @contextmanager
    def get(self, filepath: str) -> Iterator[BinaryIO]:
        file_object = None
        try:
            file_object = open(filepath, "rb")
            yield file_object
        except OSError:
            raise exceptions.StorageError(f"Can't open {filepath}")
        finally:
            if file_object is not None:
                file_object.close()

    def put(self, fileobj: IO, filepath: str, restrict: bool | None = False) -> None:
        # If we are passed an open file, seek to the beginning such that we are
        # copying the entire contents
        if not fileobj.closed:
            fileobj.seek(0)

        # If a file with the same name already exists, the new permissions
        # may not be applied.
        try:
            os.remove(filepath)
        except OSError:
            pass

        try:
            if restrict:
                # On UNIX-based systems restricted files are created with read and
                # write permissions for the user only (octal value 0o600).
                fd = os.open(
                    filepath,
                    os.O_WRONLY | os.O_CREAT,
                    stat.S_IRUSR | stat.S_IWUSR,
                )
            else:
                # Non-restricted files use the default 'mode' argument of os.open()
                # granting read, write, and execute for all users (octal mode 0o777).
                # NOTE: mode may be modified by the user's file mode creation mask
                # (umask) or on Windows limited to the smaller set of OS supported
                # permisssions.
                fd = os.open(filepath, os.O_WRONLY | os.O_CREAT)

            with os.fdopen(fd, "wb") as destination_file:
                shutil.copyfileobj(fileobj, destination_file)
                # Force the destination file to be written to disk
                # from Python's internal and the operating system's buffers.
                # os.fsync() should follow flush().
                destination_file.flush()
                os.fsync(destination_file.fileno())
        except OSError:
            raise exceptions.StorageError(f"Can't write file {filepath}")

    def remove(self, filepath: str) -> None:
        try:
            os.remove(filepath)
        except (
            FileNotFoundError,
            PermissionError,
            OSError,
        ):  # pragma: no cover
            raise exceptions.StorageError(f"Can't remove file {filepath}")

    def getsize(self, filepath: str) -> int:
        try:
            return os.path.getsize(filepath)
        except OSError:
            raise exceptions.StorageError(f"Can't access file {filepath}")

    def create_folder(self, filepath: str) -> None:
        try:
            os.makedirs(filepath)
        except OSError as e:
            # 'OSError' raised if the leaf directory already exists or cannot be
            # created. Check for case where 'filepath' has already been created and
            # silently ignore.
            if e.errno == errno.EEXIST:
                pass
            elif e.errno == errno.ENOENT and not filepath:
                raise exceptions.StorageError(
                    "Can't create a folder with an empty filepath!"
                )
            else:
                raise exceptions.StorageError(f"Can't create folder at {filepath}")

    def list_folder(self, filepath: str) -> list[str]:
        try:
            return os.listdir(filepath)
        except FileNotFoundError:
            raise exceptions.StorageError(f"Can't list folder at {filepath}")


# ---------------------------------------------------------------------------
# ReleaseStore: staged reviews with signature-gated atomic promotions
# ---------------------------------------------------------------------------


def _quiet_unlink(path: Path) -> None:
    """Remove a file, ignoring missing files and best-effort errors."""
    try:
        path.unlink()
    except OSError:
        logger.debug("Failed to remove %s", path, exc_info=True)


def _fsync_directory(directory: Path) -> None:
    """Fsync a directory so that renames/unlinks are persisted.

    Directory fsync is not supported by every filesystem; the atomicity of
    ``os.replace`` does not depend on it, so failures are logged only.
    """
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        logger.debug("fsync of directory %s failed", directory, exc_info=True)
    finally:
        os.close(dir_fd)


def _atomic_write_bytes(path: Path, payload: bytes) -> None:
    """Write ``payload`` to a temp file in ``path``'s directory and atomically
    replace ``path``. The file is flushed and fsynced before the rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / (f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}")
    try:
        with open(tmp_path, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _fsync_directory(path.parent)
    except OSError as exc:
        _quiet_unlink(tmp_path)
        raise exceptions.StorageError(f"Can't write release state at {path}") from exc


def _stream_to_pending_file(stream: IO[bytes], destination: Path) -> str:
    """Copy a seekable binary stream from offset zero to a temp file and
    atomically rename it to ``destination``.

    Returns the lowercase hex SHA-256 digest of the copied bytes.
    """
    try:
        stream.seek(0)
    except (OSError, AttributeError, ValueError) as exc:
        raise exceptions.StorageError(
            "stage() requires a seekable binary stream"
        ) from exc

    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.parent / (
        f".{destination.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    )
    digest = hashlib.sha256()
    try:
        with open(tmp_path, "wb") as output:
            while True:
                chunk = stream.read(_RELEASE_CHUNK_SIZE)
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise exceptions.StorageError("stage() stream must yield bytes")
                output.write(chunk)
                digest.update(chunk)
            output.flush()
            os.fsync(output.fileno())
        os.replace(tmp_path, destination)
        _fsync_directory(destination.parent)
    except exceptions.StorageError:
        _quiet_unlink(tmp_path)
        raise
    except OSError as exc:
        _quiet_unlink(tmp_path)
        raise exceptions.StorageError(
            f"Can't store staged artifact at {destination}"
        ) from exc
    except Exception as exc:  # broken/non-binary caller stream
        _quiet_unlink(tmp_path)
        raise exceptions.StorageError(
            f"Can't read staged artifact stream for {destination}"
        ) from exc

    return digest.hexdigest()


def _copy_blob_atomic(source: Path, destination: Path) -> None:
    """Copy an existing immutable blob to ``destination`` via a temp file and
    atomic rename (used to materialize a promoted revision)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.parent / (
        f".{destination.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    )
    try:
        with open(source, "rb") as source_handle, open(tmp_path, "wb") as dest_handle:
            shutil.copyfileobj(source_handle, dest_handle, length=_RELEASE_CHUNK_SIZE)
            dest_handle.flush()
            os.fsync(dest_handle.fileno())
        os.replace(tmp_path, destination)
        _fsync_directory(destination.parent)
    except OSError as exc:
        _quiet_unlink(tmp_path)
        raise exceptions.StorageError(
            f"Can't materialize revision blob at {destination}"
        ) from exc


def _hash_file(path: Path) -> str:
    """Return the lowercase hex SHA-256 digest of the file at ``path``."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(_RELEASE_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise exceptions.StorageError(f"Can't read artifact bytes at {path}") from exc
    return digest.hexdigest()


def _load_release_state(state_path: Path) -> dict[str, Any]:
    """Load and minimally validate an artifact's ``state.json``.

    A missing state file means the artifact has never been staged or released:
    revision ``0`` and no pending review.
    """
    try:
        with open(state_path, encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        return {"revision": 0, "sha256": None, "pending": None}
    except (OSError, json.JSONDecodeError) as exc:
        raise exceptions.StorageError(
            f"Can't read release state at {state_path}"
        ) from exc

    if not isinstance(state, dict):
        raise exceptions.StorageError(f"Invalid release state at {state_path}")

    revision = state.get("revision", 0)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise exceptions.StorageError(f"Invalid release revision in {state_path}")

    pending = state.get("pending")
    if pending is not None and (
        not isinstance(pending, dict)
        or not isinstance(pending.get("token"), str)
        or not isinstance(pending.get("sha256"), str)
    ):
        raise exceptions.StorageError(f"Invalid pending review state in {state_path}")

    return state


def _write_release_state(state_path: Path, state: dict[str, Any]) -> None:
    payload = json.dumps(
        state, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    _atomic_write_bytes(state_path, payload)


class _ArtifactPaths:
    """On-disk layout for a single artifact inside a ReleaseStore root.

    All paths are derived from the validated artifact name, which cannot
    contain path separators, so ``root / name`` cannot escape the root.
    """

    __slots__ = (
        "dir",
        "state",
        "lock",
        "revisions_dir",
        "pending_dir",
    )

    def __init__(self, root: Path, name: str) -> None:
        self.dir = root / name
        self.state = self.dir / _RELEASE_STATE_FILENAME
        self.lock = self.dir / _RELEASE_LOCK_FILENAME
        self.revisions_dir = self.dir / _RELEASE_REVISIONS_DIRNAME
        self.pending_dir = self.dir / _RELEASE_PENDING_DIRNAME

    def revision_blob(self, revision: int) -> Path:
        return self.revisions_dir / f"{revision}.bin"

    def pending_blob(self, token: str) -> Path:
        return self.pending_dir / f"{token}.bin"


class _FileLock:
    """Cross-process exclusive lock for one artifact directory.

    POSIX systems use ``fcntl.flock`` on the per-artifact ``lock`` file, which
    serializes promote/stage critical sections across processes sharing the
    same root. Where ``fcntl`` is unavailable, an in-process threading lock is
    used as a fallback.
    """

    _thread_locks: dict[str, threading.Lock] = {}
    _thread_locks_guard = threading.Lock()

    def __init__(self, lock_path: Path) -> None:
        self._lock_path = lock_path
        self._fd: int | None = None
        self._thread_lock: threading.Lock | None = None

    def __enter__(self) -> _FileLock:
        try:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            self._fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)

            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_EX)
            else:  # pragma: no cover - POSIX is the tested platform
                with _FileLock._thread_locks_guard:
                    thread_lock = _FileLock._thread_locks.setdefault(
                        str(self._lock_path), threading.Lock()
                    )
                thread_lock.acquire()
                self._thread_lock = thread_lock
        except OSError as exc:
            if self._fd is not None:
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = None
            raise exceptions.StorageError(
                f"Can't acquire release lock at {self._lock_path}"
            ) from exc

        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: Any,
    ) -> None:
        try:
            if self._fd is not None and fcntl is not None:
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
                except OSError:
                    logger.debug("Failed to unlock %s", self._lock_path, exc_info=True)
            if self._fd is not None:
                try:
                    os.close(self._fd)
                except OSError:
                    logger.debug(
                        "Failed to close lock %s", self._lock_path, exc_info=True
                    )
        finally:
            if self._thread_lock is not None:
                self._thread_lock.release()
            self._fd = None
            self._thread_lock = None


def _coerce_trusted_key(key: Any) -> Any:
    """Normalize a caller-provided trusted public key to a verifier object.

    Accepted forms:

    * a ``securesystemslib.signer.Key`` instance (or any object exposing
      ``keyid`` and ``verify_signature``);
    * a ``Key.to_dict()``-style mapping (with an additional ``keyid`` field);
    * a PEM public key as ``str``/``bytes`` or a path to a PEM file;
    * a 64-character hexadecimal raw Ed25519 public key.

    Any failure is reported as ``StorageError`` because the trusted-key list
    is a ReleaseStore storage parameter.
    """
    if hasattr(key, "verify_signature") and hasattr(key, "keyid"):
        return key

    # A raw pyca/cryptography public key object (e.g. the result of
    # load_pem_public_key()) can be normalized to an SSlibKey.
    if hasattr(key, "public_bytes") and hasattr(key, "verify"):
        try:
            return SSlibKey.from_crypto(key)
        except Exception as exc:
            raise exceptions.StorageError("Invalid trusted public key object") from exc

    if isinstance(key, dict):
        keyid = key.get("keyid")
        if not isinstance(keyid, str):
            raise exceptions.StorageError(
                "trusted key mapping must contain a string 'keyid'"
            )
        key_dict = {field: value for field, value in key.items() if field != "keyid"}
        try:
            return Key.from_dict(keyid, dict(key_dict))
        except (KeyError, TypeError, ValueError) as exc:
            raise exceptions.StorageError("Invalid trusted public key mapping") from exc

    if isinstance(key, (str, bytes)):
        return _coerce_key_string(key)

    raise exceptions.StorageError(
        "ReleaseStore keys must be Key instances, PEM public keys/paths, "
        "or raw hexadecimal Ed25519 public keys"
    )


def _load_pem_public_key(pem_bytes: bytes) -> SSlibKey:
    """Load a PEM public key into an SSlibKey (requires cryptography)."""
    if load_pem_public_key is None:
        raise exceptions.StorageError(
            "Loading PEM public keys requires the 'cryptography' library"
        )
    return SSlibKey.from_crypto(load_pem_public_key(pem_bytes))


def _coerce_key_string(key_data: str | bytes) -> Any:
    """Load a trusted key from PEM data, a PEM file path, or raw Ed25519 hex."""
    if isinstance(key_data, bytes):
        pem_bytes = key_data
        text = key_data.decode("utf-8", errors="replace")
    else:
        text = key_data
        pem_bytes = key_data.encode("utf-8")

    try:
        if "-----BEGIN" in text:
            return _load_pem_public_key(pem_bytes)

        if isinstance(key_data, str):
            candidate = Path(key_data)
            try:
                if candidate.is_file():
                    file_bytes = candidate.read_bytes()
                    if b"-----BEGIN" in file_bytes:
                        return _load_pem_public_key(file_bytes)
            except OSError as exc:
                raise exceptions.StorageError(
                    f"Can't read trusted public key file {key_data!r}"
                ) from exc

        if _HEX64_RE.fullmatch(text):
            public_hex = text.lower()
            keyid = compute_default_keyid("ed25519", "ed25519", {"public": public_hex})
            return SSlibKey(keyid, "ed25519", "ed25519", {"public": public_hex})
    except exceptions.StorageError:
        raise
    except Exception as exc:  # malformed PEM / unsupported key
        raise exceptions.StorageError("Invalid trusted public key data") from exc

    raise exceptions.StorageError(
        "Unsupported trusted public key format: expected a PEM public key, "
        "a path to one, or a 64-character hexadecimal Ed25519 key"
    )


def _coerce_approval(approval: Any) -> Signature:
    """Normalize a promotion approval to a Signature instance."""
    if isinstance(approval, Signature):
        return approval

    if isinstance(approval, dict):
        try:
            return Signature.from_dict(dict(approval))
        except (KeyError, TypeError, ValueError) as exc:
            raise exceptions.StorageError(
                "promote() approval must be a Signature object"
            ) from exc

    raise exceptions.StorageError(
        "promote() approval must be a securesystemslib.signer.Signature"
    )


def _validated_store_name(name: Any) -> str:
    try:
        return validate_artifact_name(name)
    except ValueError as exc:
        raise exceptions.StorageError(str(exc)) from exc


def _validated_revision_argument(revision: Any) -> int:
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise exceptions.StorageError(
            "revision must be a positive integer when provided"
        )
    return revision


class ReleaseStore:
    """A local directory store for artifact reviews and signature-gated releases.

    A ``ReleaseStore`` manages one release *scope* under a local ``root``
    directory. Artifacts are first staged (a pending review version with an
    opaque ``token``), then promoted only when a trusted key signs the
    dedicated five-field promotion statement
    ``(scope, name, token, expected, sha256)`` and all optimistic checks
    (current revision, pending token and pending bytes digest) still match.

    The on-disk state uses atomic file replacement and per-artifact
    cross-process locks, so concurrent promotions of the same name and
    expected revision release the artifact at most once, and a failed or
    interrupted operation leaves either the complete previous state or the
    complete new state. Promoted revisions are immutable blobs and remain
    readable by streams opened before a later promotion.

    Args:
        root: Existing or to-be-created local directory that holds the store
            state. Reopening the same ``root`` with the same ``scope`` and
            trusted keys continues the release history.
        scope: Non-empty ASCII identifier of this release domain. It is
            embedded in every promotion signature and must match the scope
            used by ``Signer.sign_promotion``.
        keys: List of trusted public keys (``securesystemslib.signer.Key``
            instances, PEM strings/bytes/paths, or raw hex Ed25519 keys).
            A promotion approval must verify with one of these keys.

    Raises:
        securesystemslib.exceptions.StorageError: If the root/scope/keys
            parameters are invalid or the root cannot be created/accessed.

    Usage with the repository Ed25519 PEM test keys::

        import io
        from cryptography.hazmat.primitives.serialization import (
            load_pem_public_key,
        )
        from securesystemslib import hash as sslib_hash
        from securesystemslib.signer import CryptoSigner, SSlibKey
        from securesystemslib.storage import ReleaseStore

        public_pem = open("tests/data/pems/ed25519_public.pem", "rb").read()
        public_key = SSlibKey.from_crypto(load_pem_public_key(public_pem))
        signer = CryptoSigner.from_priv_key_uri(
            "file2:tests/data/pems/ed25519_private.pem", public_key
        )

        store = ReleaseStore("/path/to/store-root", "my-scope", [public_key])

        data = b"reviewed artifact bytes"
        token = store.stage("app.tar.gz", io.BytesIO(data))

        with store.preview("app.tar.gz", token) as review:
            digest = sslib_hash.digest_fileobject(review).hexdigest()

        expected = store.revision("app.tar.gz")  # 0 before first release
        approval = signer.sign_promotion(
            "my-scope", "app.tar.gz", token, expected, digest
        )
        new_revision = store.promote(
            "app.tar.gz", token, expected, approval
        )  # == expected + 1 == 1

        with store.get("app.tar.gz") as released:
            assert released.read() == data

        digest_obj = sslib_hash.digest_filename(
            "app.tar.gz", storage_backend=store, revision=new_revision
        )
    """

    def __init__(
        self,
        root: str | os.PathLike[str] | bytes | os.PathLike[bytes],
        scope: str,
        keys: Sequence[Any],
    ) -> None:
        try:
            fs_root = os.fspath(root)
        except TypeError as exc:
            raise exceptions.StorageError(
                "ReleaseStore root must be a filesystem path"
            ) from exc

        if isinstance(fs_root, bytes):
            root_path = Path(os.fsdecode(fs_root))
        else:
            root_path = Path(fs_root)

        try:
            validate_scope(scope)
        except ValueError as exc:
            raise exceptions.StorageError(
                f"Invalid ReleaseStore scope {scope!r}: {exc}"
            ) from exc

        if isinstance(keys, (str, bytes)) or not isinstance(keys, Sequence):
            raise exceptions.StorageError(
                "ReleaseStore keys must be a list (sequence) of trusted public keys"
            )

        try:
            root_path.mkdir(parents=True, exist_ok=True)
        except (OSError, ValueError) as exc:
            raise exceptions.StorageError(
                f"Can't create ReleaseStore root at {root_path!r}"
            ) from exc

        try:
            root_is_directory = root_path.is_dir()
        except OSError as exc:
            raise exceptions.StorageError(
                f"Can't access ReleaseStore root at {root_path!r}"
            ) from exc

        if not root_is_directory:
            raise exceptions.StorageError(
                f"ReleaseStore root is not a directory: {root_path}"
            )

        trusted_keys = [_coerce_trusted_key(key) for key in keys]

        self._root = root_path
        self._scope = scope
        self._keys: tuple[Any, ...] = tuple(trusted_keys)

    @property
    def root(self) -> Path:
        """The local directory holding this store's state."""
        return self._root

    @property
    def scope(self) -> str:
        """The non-empty ASCII scope identifier bound into promotion signatures."""
        return self._scope

    @property
    def keys(self) -> tuple[Any, ...]:
        """The normalized tuple of trusted public keys."""
        return self._keys

    def _paths(self, name: str) -> _ArtifactPaths:
        return _ArtifactPaths(self._root, name)

    def stage(self, name: str, stream: IO[bytes]) -> str:
        """Store the pending review version of ``name`` from a seekable binary
        ``stream`` (read from offset zero) and return a unique token.

        Staging a new version replaces the previous pending review for the
        same name and invalidates its token. The in-use revision is unaffected
        until a valid approval is promoted.

        Raises:
            securesystemslib.exceptions.StorageError: If ``name`` is invalid,
                the stream cannot be read/copied, or storage I/O fails.
        """
        name = _validated_store_name(name)
        if not hasattr(stream, "read") or not hasattr(stream, "seek"):
            raise exceptions.StorageError("stage() requires a seekable binary stream")

        paths = self._paths(name)
        try:
            paths.dir.mkdir(parents=True, exist_ok=True)
            paths.pending_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise exceptions.StorageError(
                f"Can't create release directory for artifact {name!r}"
            ) from exc

        token = new_token()
        pending_blob = paths.pending_blob(token)
        digest_hex = _stream_to_pending_file(stream, pending_blob)

        # Swap the pending pointer atomically under the per-artifact lock so
        # concurrent stages/promotions observe a consistent single pending.
        with _FileLock(paths.lock):
            state = _load_release_state(paths.state)
            previous_pending = state.get("pending")
            state["pending"] = {"token": token, "sha256": digest_hex}
            _write_release_state(paths.state, state)

        if (
            isinstance(previous_pending, dict)
            and isinstance(previous_pending.get("token"), str)
            and previous_pending["token"] != token
        ):
            # The replaced pending blob is no longer referenced; removal is
            # best-effort and must not undo the completed stage.
            _quiet_unlink(paths.pending_blob(previous_pending["token"]))

        return token

    @contextmanager
    def preview(self, name: str, token: str) -> Iterator[BinaryIO]:
        """Open the current pending review bytes for ``name``.

        ``token`` must equal the token returned by the most recent
        :meth:`stage` for ``name``; otherwise (including after a newer stage
        replaced the review) ``StorageError`` is raised. The yielded binary
        file is an independent read-only stream to the immutable staged blob.
        """
        name = _validated_store_name(name)
        if not isinstance(token, str) or not token:
            raise exceptions.StorageError("preview() token must be a non-empty string")

        paths = self._paths(name)
        with _FileLock(paths.lock):
            state = _load_release_state(paths.state)
            pending = state.get("pending")
            if not isinstance(pending, dict) or pending.get("token") != token:
                raise exceptions.StorageError(
                    f"No current pending review matching token for artifact {name!r}"
                )
            blob_path = paths.pending_blob(token)
            try:
                file_object = open(blob_path, "rb")
            except OSError as exc:
                raise exceptions.StorageError(
                    f"Can't open pending review for artifact {name!r}"
                ) from exc

        try:
            yield file_object
        finally:
            file_object.close()

    def revision(self, name: str) -> int:
        """Return the in-use revision of ``name``.

        Returns ``0`` when the artifact has never been promoted.
        """
        name = _validated_store_name(name)
        state = _load_release_state(self._paths(name).state)
        return int(state["revision"])

    @contextmanager
    def get(self, name: str, revision: int | None = None) -> Iterator[BinaryIO]:
        """Open the in-use released bytes of ``name``.

        With ``revision=None`` (default) the current in-use revision is opened
        and the returned stream is bound to that immutable version at open
        time: a promotion happening while the stream is open does not affect
        the bytes read. With an explicit ``revision`` the exact released
        revision is opened; revisions that do not exist (including ``0``) raise
        ``StorageError``.

        This method does not implement the generic
        :class:`StorageBackendInterface` contract (whose ``get`` takes only a
        path) but is duck-type compatible with
        :func:`securesystemslib.hash.digest_filename`.
        """
        name = _validated_store_name(name)
        if revision is not None:
            revision = _validated_revision_argument(revision)

        paths = self._paths(name)
        state = _load_release_state(paths.state)
        current_revision = int(state["revision"])

        if revision is None:
            resolved_revision = current_revision
        else:
            resolved_revision = revision
            if resolved_revision > current_revision:
                raise exceptions.StorageError(
                    f"Revision {resolved_revision} of artifact {name!r} is not "
                    f"available; current revision is {current_revision}"
                )

        if resolved_revision < 1:
            raise exceptions.StorageError(
                f"Artifact {name!r} has no released revision yet"
            )

        blob_path = paths.revision_blob(resolved_revision)
        try:
            file_object = open(blob_path, "rb")
        except OSError as exc:
            raise exceptions.StorageError(
                f"Can't open revision {resolved_revision} of artifact {name!r}"
            ) from exc

        try:
            yield file_object
        finally:
            file_object.close()

    def promote(
        self,
        name: str,
        token: str,
        expected: int,
        approval: Signature,
    ) -> int:
        """Validate and apply a signed promotion for a pending review.

        The caller supplies the ``token`` from :meth:`stage`, the ``expected``
        revision obtained from :meth:`revision` before signing, and the
        :class:`securesystemslib.signer.Signature` produced by
        ``Signer.sign_promotion(scope, name, token, expected, sha256)``.

        Under a per-artifact cross-process lock this method:

        1. checks ``expected`` equals the current in-use revision;
        2. checks ``token`` equals the current pending review token (a late
           approval for a superseded stage is rejected here);
        3. recomputes the pending bytes' SHA-256 and checks it against the
           staged digest embedded in the approval statement;
        4. verifies the signature over the canonical five-field statement
           using a trusted key;
        5. materializes the immutable next revision and atomically commits
           the new revision while consuming the pending token.

        Returns the new revision, ``expected + 1``.

        Raises:
            securesystemslib.exceptions.StorageError: On any mismatch,
                missing state/file, invalid parameters, failed signature
                verification or I/O error. The state is left unchanged on
                failure.
        """
        name = _validated_store_name(name)

        if not isinstance(token, str) or not token:
            raise exceptions.StorageError("promote() token must be a non-empty string")
        if isinstance(expected, bool) or not isinstance(expected, int):
            raise exceptions.StorageError(
                "promote() expected must be a non-negative integer"
            )
        if expected < 0:
            raise exceptions.StorageError(
                "promote() expected must be a non-negative integer"
            )

        signature = _coerce_approval(approval)

        paths = self._paths(name)
        try:
            paths.dir.mkdir(parents=True, exist_ok=True)
            paths.revisions_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise exceptions.StorageError(
                f"Can't create release directory for artifact {name!r}"
            ) from exc

        with _FileLock(paths.lock):
            state = _load_release_state(paths.state)
            current_revision = int(state["revision"])

            # Optimistic revision check: an approval signed for an older
            # expected revision (or a contended promotion that already won)
            # must not release anything.
            if expected != current_revision:
                raise exceptions.StorageError(
                    f"Revision mismatch for artifact {name!r}: approval expects "
                    f"revision {expected}, current revision is {current_revision}"
                )

            pending = state.get("pending")
            if not isinstance(pending, dict):
                raise exceptions.StorageError(
                    f"Artifact {name!r} has no pending review to promote"
                )

            pending_token = pending.get("token")
            pending_digest = pending.get("sha256")
            if pending_token != token:
                raise exceptions.StorageError(
                    f"Token mismatch for artifact {name!r}: the approval token "
                    "does not match the current pending review"
                )
            if not isinstance(pending_digest, str):
                raise exceptions.StorageError(
                    f"Invalid pending review digest for artifact {name!r}"
                )

            pending_blob = paths.pending_blob(token)
            actual_digest = _hash_file(pending_blob)
            if actual_digest != pending_digest:
                raise exceptions.StorageError(
                    f"Pending review bytes digest mismatch for artifact {name!r}"
                )

            try:
                message = promotion_message(
                    self._scope, name, token, expected, pending_digest
                )
            except ValueError as exc:
                raise exceptions.StorageError(
                    f"Invalid promotion statement for artifact {name!r}"
                ) from exc

            self._verify_promotion_signature(signature, message, name)

            new_revision = current_revision + 1
            revision_blob = paths.revision_blob(new_revision)

            # Materialize the immutable released blob first; only then commit
            # the single state.json swap that advances the revision and
            # consumes the pending token atomically.
            _copy_blob_atomic(pending_blob, revision_blob)

            new_state: dict[str, Any] = {
                "revision": new_revision,
                "sha256": pending_digest,
                "pending": None,
            }
            _write_release_state(paths.state, new_state)

            # The pending blob is now unreferenced; remove it best-effort.
            _quiet_unlink(pending_blob)

        return new_revision

    def _verify_promotion_signature(
        self, signature: Signature, message: bytes, name: str
    ) -> None:
        """Verify ``signature`` over ``message`` with one trusted key.

        Raises StorageError if no trusted key matches the signature keyid or
        the signature does not verify.
        """
        for key in self._keys:
            keyid = getattr(key, "keyid", None)
            if keyid != signature.keyid:
                continue
            try:
                key.verify_signature(signature, message)
            except Exception as exc:
                # A bad signature raises UnverifiedSignatureError; process
                # failures (missing crypto backend, malformed encoding, ...)
                # raise other errors. At the store boundary every verification
                # failure is a StorageError; try the next matching key first.
                logger.debug(
                    "Trusted key %s failed to verify promotion approval",
                    keyid,
                    exc_info=exc,
                )
                continue
            return

        raise exceptions.StorageError(
            f"Promotion approval for artifact {name!r} was not verified by any "
            "trusted key"
        )
