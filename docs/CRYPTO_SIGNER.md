
# CryptoSigner

`CryptoSigner` implements signing with file-based *rsa*, *ecdsa* and *ed25519*
keys. New private key material can be created with the provided simple API
or with [cryptography](https://cryptography.io/).

Loading the signer at signing time works through the generic
`Signer.from_priv_key_uri()` method using the "file2:" URI.

## Code examples

### 1. Generate key content

`CryptoSigner` provides `generate_{rsa, ed25519, ecdsa}` methods to create new
private key material.

```python
from securesystemslib.signer import CryptoSigner

signer = CryptoSigner.generate_ed25519()

# store private key securely
with open ("privkey.pem", "wb") as f:
    f.write(signer.private_bytes)

# Publish the public key
pubkey = signer.public_key
print(pubkey.to_dict())
```

For more control over the key material, the cryptography API can be used

<details><summary>Generating a new private key with cryptography</summary>

```python
from cryptography.hazmat.primitives.asymmetric import rsa
from securesystemslib.signer import CryptoSigner

# Generate key pair with non-default arguments
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=4096,
)

signer = CryptoSigner(private_key)

# store private key securely
with open ("privkey.pem", "wb") as f:
    f.write(signer.private_bytes)

# Publish the public key
pubkey = signer.public_key
print(pubkey.to_dict())
```
</details>

<details><summary>Using an existing private key</summary>

```python
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from securesystemslib.signer import CryptoSigner

# Load a PEM encoded key from disk
with open("privkey.pem", "rb") as f:
    private_key = load_pem_private_key(f.read(), None)

signer = CryptoSigner(private_key)

# Publish the public key
pubkey = signer.public_key
print(pubkey.to_dict())
```
</details>

### 2. Load and use signer

Signer usage is not specific to CryptoSigner:

```python
from securesystemslib.signer import Signer

# Load signer using URI that points to private key bytes
signer = Signer.from_priv_key_uri("file2:privkey.pem", pubkey)
signature = signer.sign(b"data")
print(signature.to_dict())
```

### 3. Load an encrypted private key

Encrypted PKCS#8 PEM files (the `-----BEGIN ENCRYPTED PRIVATE KEY-----`
envelope, as produced by `cryptography`'s `BestAvailableEncryption` or
OpenSSL) are supported. Pass a `secrets_handler` callback: it is called
**exactly once** with the secret name `"passphrase"` and must return a
non-empty `str`, which is encoded as UTF-8 and used to decrypt the key.

The file bytes are read before the callback runs, so even if the file is
replaced while the callback is waiting for input, the key that was on disk
when loading started is imported. A signer loaded from an encrypted file can
`sign()` normally, but reading its `private_bytes` property raises
`ValueError` (the legacy property exports an *unencrypted* PKCS#8 key).
Unencrypted files are imported exactly as before and the callback is never
called.

```python
from getpass import getpass

from securesystemslib.signer import Signer


def passphrase_handler(secret_name: str) -> str:
    # For encrypted file2: keys the secret name is always "passphrase".
    return getpass(f"Enter {secret_name}: ")


signer = Signer.from_priv_key_uri(
    "file2:/path/to/encrypted_privkey.pem",
    public_key,
    passphrase_handler,
)
signature = signer.sign(b"data")
```

The repository ships encrypted PKCS#8 fixtures under
[`tests/data/pems`](../tests/data/pems) (the `*_private_encrypted.pem` files;
the test passphrase is `hunter2`). The following runnable example imports the
Ed25519 fixture and signs with it:

```python
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib.signer import Signer, SSlibKey

PEMS_DIR = Path("tests/data/pems")
passphrase = "hunter2"  # passphrase of the shipped test fixtures

# The public key can also come from key metadata (SSlibKey); deriving it from
# the decrypted private key is only a convenience for this example.
private_key = load_pem_private_key(
    (PEMS_DIR / "ed25519_private_encrypted.pem").read_bytes(),
    passphrase.encode("utf-8"),
)
public_key = SSlibKey.from_crypto(private_key.public_key())

calls = []


def secrets_handler(secret_name: str) -> str:
    calls.append(secret_name)
    return passphrase


signer = Signer.from_priv_key_uri(
    f"file2:{PEMS_DIR / 'ed25519_private_encrypted.pem'}",
    public_key,
    secrets_handler,
)
assert calls == ["passphrase"]
print(signer.sign(b"hello").to_dict())
```

`ValueError` is raised when the callback is missing, returns an empty or
non-string value, the passphrase cannot decrypt the key, or the public key
material does not match `public_key`. Any exception raised by the callback
itself propagates unchanged.

### 4. Rotate the passphrase in place

`CryptoSigner.rewrap_private_file()` decrypts an encrypted PKCS#8 PEM with the
old passphrase, verifies that its public key material matches `public_key`,
and writes the **same** private key back to the same path encrypted with the
new passphrase:

```python
from securesystemslib.signer import CryptoSigner

CryptoSigner.rewrap_private_file(
    "/absolute/path/to/encrypted_privkey.pem",
    public_key,
    old_passphrase="old-passphrase",
    new_passphrase="new-passphrase",
)
```

Requirements and guarantees:

* `path` must be the absolute path of an existing regular file on a local
  Linux filesystem. Both passphrases must be non-empty, distinct `str` values
  (encoded as UTF-8).
* Invalid passphrase arguments, an unencrypted file, a wrong old passphrase,
  a public key mismatch, or a file version that was already replaced by
  another rotation raise `ValueError`. Filesystem I/O errors raise `OSError`,
  and a failed call never modifies the file.
* The write goes through `FilesystemBackend.put(..., restrict=True)`: the new
  PEM is written to a temporary file in the same directory, fsynced and
  atomically renamed into place with mode `0o600`. The old file stays intact
  if the write fails, and concurrent readers (including `file2:` imports)
  only ever observe a complete old or new PEM. No plaintext private key is
  written to disk.
* Concurrent rotations of the same path from multiple processes are
  coordinated with an advisory lock and a file-version check: at most one
  rotation succeeds; the others raise `ValueError`.
* After a successful rotation, reopening the path only accepts the new
  passphrase, while signers already imported with the old passphrase keep
  signing (they hold the key in memory).

The example below copies a shipped fixture into a temporary directory and
rotates its passphrase without touching the repository fixtures:

```python
import shutil
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)

from securesystemslib.signer import CryptoSigner, Signer, SSlibKey

PEMS_DIR = Path("tests/data/pems")


def der_private_key(key):
    return key.private_bytes(
        encoding=Encoding.DER,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )


with tempfile.TemporaryDirectory() as tmpdir:
    key_path = Path(tmpdir) / "rsa_private_encrypted.pem"
    shutil.copy(PEMS_DIR / "rsa_private_encrypted.pem", key_path)

    old_key = load_pem_private_key(key_path.read_bytes(), b"hunter2")
    public_key = SSlibKey.from_crypto(old_key.public_key())
    public_key.scheme = "rsassa-pss-sha256"

    CryptoSigner.rewrap_private_file(
        str(key_path),
        public_key,
        old_passphrase="hunter2",
        new_passphrase="a-brand-new-passphrase",
    )

    # The new passphrase decrypts the same key; the old one no longer works.
    new_key = load_pem_private_key(
        key_path.read_bytes(), b"a-brand-new-passphrase"
    )
    assert der_private_key(new_key) == der_private_key(old_key)

    # Import the rotated file with the new passphrase and sign.
    signer = Signer.from_priv_key_uri(
        f"file2:{key_path}",
        public_key,
        lambda secret_name: "a-brand-new-passphrase",
    )
    public_key.verify_signature(signer.sign(b"rotated"), b"rotated")
    print("rotation example OK")
```
