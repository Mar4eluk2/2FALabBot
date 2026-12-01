"""Потоковые архивы AES-256-GCM с ключом Windows DPAPI или переносимым ключом."""

from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from pathlib import Path
import os
import secrets
from tempfile import NamedTemporaryFile
from typing import BinaryIO, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.services import ServiceError

MAGIC = b"PHARMABACKUP\x01"
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024


def state_directory() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local" / "share")) / "PharmacyIS"


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        raise ServiceError("На этой платформе задайте BACKUP_ENCRYPTION_KEY.")
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    incoming, outgoing = _Blob(len(data), buffer), _Blob()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    operation = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not operation(ctypes.byref(incoming), None, None, None, None, 1, ctypes.byref(outgoing)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(outgoing.data, outgoing.size)
    finally:
        kernel32.LocalFree(outgoing.data)


def _key(create: bool) -> bytes:
    portable = os.environ.get("BACKUP_ENCRYPTION_KEY")
    if portable:
        try:
            key = base64.b64decode(portable, altchars=b"-_", validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ServiceError("BACKUP_ENCRYPTION_KEY должен содержать 32 байта в Base64.") from exc
    else:
        path = state_directory() / "backup-key.dpapi"
        if create and not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(dir=path.parent, delete=False) as output:
                temporary = Path(output.name)
                try:
                    output.write(_dpapi(secrets.token_bytes(32), protect=True))
                    output.close()
                    try:
                        os.link(temporary, path)
                    except FileExistsError:
                        pass
                finally:
                    output.close()
                    temporary.unlink(missing_ok=True)
        try:
            key = _dpapi(path.read_bytes(), protect=False)
        except FileNotFoundError as exc:
            raise ServiceError("Ключ резервных копий отсутствует в профиле Windows.") from exc
    if len(key) != 32:
        raise ServiceError("Ключ резервного копирования должен содержать 32 байта.")
    return key


class _EncryptedWriter:
    def __init__(self, output: BinaryIO, kind: bytes):
        self.output = output
        nonce = secrets.token_bytes(NONCE_SIZE)
        self.encryptor = Cipher(algorithms.AES(_key(create=True)), modes.GCM(nonce)).encryptor()
        header = MAGIC + kind + nonce
        self.encryptor.authenticate_additional_data(header)
        output.write(header)

    def write(self, data: bytes) -> int:
        self.output.write(self.encryptor.update(data))
        return len(data)

    def flush(self) -> None:
        self.output.flush()

    def finish(self) -> None:
        self.output.write(self.encryptor.finalize())
        self.output.write(self.encryptor.tag)


@contextmanager
def encrypted_writer(path: Path, kind: bytes) -> Iterator[_EncryptedWriter]:
    """Публикует файл атомарно после записи тега аутентификации."""
    with NamedTemporaryFile(dir=path.parent, prefix=".encrypted-", delete=False) as output:
        temporary = Path(output.name)
        try:
            writer = _EncryptedWriter(output, kind)
            yield writer
            writer.finish()
            output.flush()
            os.fsync(output.fileno())
            output.close()
            os.link(temporary, path)
        finally:
            output.close()
            temporary.unlink(missing_ok=True)


def decrypt_into(path: Path, kind: bytes, output: BinaryIO) -> None:
    """Получатель должен использовать результат только после успешной проверки тега."""
    header_size = len(MAGIC) + 1 + NONCE_SIZE
    try:
        with path.open("rb") as source:
            header = source.read(header_size)
            source.seek(0, os.SEEK_END)
            ciphertext_size = source.tell() - header_size - TAG_SIZE
            if len(header) != header_size or not header.startswith(MAGIC + kind) or ciphertext_size < 0:
                raise ServiceError("Файл не является резервной копией выбранного типа.")
            source.seek(-TAG_SIZE, os.SEEK_END)
            tag = source.read(TAG_SIZE)
            source.seek(header_size)
            decryptor = Cipher(algorithms.AES(_key(create=False)), modes.GCM(header[-NONCE_SIZE:], tag)).decryptor()
            decryptor.authenticate_additional_data(header)
            remaining = ciphertext_size
            while remaining:
                chunk = source.read(min(remaining, CHUNK_SIZE))
                if not chunk:
                    raise ServiceError("Резервная копия повреждена.")
                output.write(decryptor.update(chunk))
                remaining -= len(chunk)
            output.write(decryptor.finalize())
    except InvalidTag as exc:
        raise ServiceError("Резервная копия повреждена или зашифрована другим ключом.") from exc
