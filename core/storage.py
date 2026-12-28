"""Binary JPG/PNG photo validation and Cloudinary upload helper (FR-016, NFR-003, DR-035..DR-037)."""

from dataclasses import dataclass
import hashlib
import json
import logging
import math
from pathlib import PurePosixPath
import struct
import time
from typing import BinaryIO, Protocol
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

from django.conf import settings

from core.models import RequestPhoto

logger = logging.getLogger(__name__)

MAX_PHOTO_SIZE_KB = 5120
MAX_PHOTO_BYTES = MAX_PHOTO_SIZE_KB * 1024  # 5,242,880 bytes (5 MB)
CLOUDINARY_UPLOAD_TIMEOUT_SECONDS = 4.5

PHOTO_TOO_LARGE_MESSAGE = "Photo must be 5 MB (5,120 KB) or smaller."
PHOTO_EMPTY_MESSAGE = "Uploaded photo file is empty."
PHOTO_UNSUPPORTED_TYPE_MESSAGE = "Only valid JPG or PNG images up to 5 MB are allowed."
PHOTO_UPLOAD_FAILED_MESSAGE = "Photo could not be uploaded. Please try again."

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_VALID_BIT_DEPTHS: dict[int, tuple[int, ...]] = {
    0: (1, 2, 4, 8, 16),  # Grayscale
    2: (8, 16),           # Truecolor RGB
    3: (1, 2, 4, 8),      # Indexed-color
    4: (8, 16),           # Grayscale + alpha
    6: (8, 16),           # Truecolor RGBA
}
_JPEG_SOF_MARKERS = frozenset(
    {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
)
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9})


class UploadedFileLike(Protocol):
    """Minimal protocol satisfied by Django UploadedFile / SimpleUploadedFile."""

    name: str | None
    size: int | None

    def read(self, size: int = -1) -> bytes: ...
    def seek(self, offset: int, whence: int = 0) -> int: ...


@dataclass(frozen=True, slots=True)
class ValidatedPhoto:
    """Verified binary photo payload ready for Cloudinary upload and RequestPhoto persistence."""

    filename: str
    content: bytes
    file_type: str  # RequestPhoto.FileType.JPG | RequestPhoto.FileType.PNG
    file_size_kb: int
    mime_type: str


class PhotoValidationError(Exception):
    """Raised when an attached photo fails size, extension, or binary header/structure checks (FR-016)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class PhotoUploadError(Exception):
    """Raised when uploading a validated photo to Cloudinary fails (FR-016)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _verify_png_bytes(data: bytes) -> bool:
    """Verify PNG 8-byte signature, IHDR dimensions/CRC, and IEND termination."""
    if len(data) < 33 or not data.startswith(_PNG_SIGNATURE):
        return False

    # First chunk MUST be IHDR of length 13
    ihdr_len, ihdr_type = struct.unpack(">I4s", data[8:16])
    if ihdr_len != 13 or ihdr_type != b"IHDR" or len(data) < 33:
        return False

    ihdr_payload = data[16:29]
    (ihdr_crc,) = struct.unpack(">I", data[29:33])
    if (zlib.crc32(b"IHDR" + ihdr_payload) & 0xFFFFFFFF) != ihdr_crc:
        return False

    width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
        ">IIBBBBB", ihdr_payload
    )
    if width <= 0 or height <= 0:
        return False
    if color_type not in _PNG_VALID_BIT_DEPTHS or bit_depth not in _PNG_VALID_BIT_DEPTHS[color_type]:
        return False
    if comp != 0 or filt != 0 or interlace not in (0, 1):
        return False

    # Walk PNG chunks to verify framing and trailing IEND
    offset = 8
    total = len(data)
    saw_idat = False
    while offset + 8 <= total:
        chunk_len, chunk_type = struct.unpack(">I4s", data[offset : offset + 8])
        chunk_end = offset + 8 + chunk_len + 4
        if chunk_end > total:
            return False
        if chunk_type == b"IDAT" and chunk_len > 0:
            saw_idat = True
        if chunk_type == b"IEND":
            if chunk_len != 0 or chunk_end != total:
                return False
            (iend_crc,) = struct.unpack(">I", data[offset + 8 : chunk_end])
            if (zlib.crc32(b"IEND") & 0xFFFFFFFF) != iend_crc:
                return False
            return saw_idat
        offset = chunk_end

    return False


def _verify_jpeg_bytes(data: bytes) -> bool:
    """Verify JPEG SOI, marker framing, SOF positive dimensions, SOS scan, and EOI termination."""
    total = len(data)
    if total < 12 or data[0:3] != b"\xff\xd8\xff":
        return False
    if not data.endswith(b"\xff\xd9"):
        return False

    offset = 2
    saw_sof = False
    while offset < total - 2:
        if data[offset] != 0xFF:
            return False
        while offset < total and data[offset] == 0xFF:
            offset += 1
        if offset >= total:
            return False
        marker = data[offset]
        offset += 1

        if marker == 0x00:
            return False
        if marker == 0xD9:
            return saw_sof and offset == total
        if marker in _JPEG_STANDALONE_MARKERS:
            continue

        if offset + 2 > total:
            return False
        (seg_len,) = struct.unpack(">H", data[offset : offset + 2])
        if seg_len < 2 or offset + seg_len > total:
            return False

        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 8:
                return False
            precision = data[offset + 2]
            height, width = struct.unpack(">HH", data[offset + 3 : offset + 7])
            if precision not in (8, 12, 16) or width <= 0 or height <= 0:
                return False
            saw_sof = True

        if marker == 0xDA:  # Start of Scan: entropy-coded stream runs up to trailing EOI
            return saw_sof and (offset + seg_len) < total

        offset += seg_len

    return False


def validate_photo_upload(uploaded_file: UploadedFileLike | BinaryIO) -> ValidatedPhoto:
    """Validate an uploaded image is a genuine JPG or PNG within 1..5120 KB before external upload (FR-016, NFR-003)."""
    if isinstance(uploaded_file, ValidatedPhoto):
        return uploaded_file

    declared_size = getattr(uploaded_file, "size", None)
    if isinstance(declared_size, int):
        if declared_size <= 0:
            raise PhotoValidationError("empty_file", PHOTO_EMPTY_MESSAGE)
        if declared_size > MAX_PHOTO_BYTES:
            raise PhotoValidationError("file_too_large", PHOTO_TOO_LARGE_MESSAGE)

    if hasattr(uploaded_file, "seek"):
        try:
            uploaded_file.seek(0)
        except (OSError, ValueError):
            pass

    raw = uploaded_file.read(MAX_PHOTO_BYTES + 1)
    if hasattr(uploaded_file, "seek"):
        try:
            uploaded_file.seek(0)
        except (OSError, ValueError):
            pass

    if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0:
        raise PhotoValidationError("empty_file", PHOTO_EMPTY_MESSAGE)
    if len(raw) > MAX_PHOTO_BYTES:
        raise PhotoValidationError("file_too_large", PHOTO_TOO_LARGE_MESSAGE)

    raw_bytes = bytes(raw)
    raw_name = (getattr(uploaded_file, "name", None) or "attachment").strip()
    safe_name = PurePosixPath(raw_name.replace("\\", "/")).name or "attachment"
    ext = PurePosixPath(safe_name).suffix.lower()

    if ext == ".png" and _verify_png_bytes(raw_bytes):
        resolved_type = RequestPhoto.FileType.PNG
        mime_type = "image/png"
    elif ext in (".jpg", ".jpeg") and _verify_jpeg_bytes(raw_bytes):
        resolved_type = RequestPhoto.FileType.JPG
        mime_type = "image/jpeg"
    else:
        raise PhotoValidationError("unsupported_type", PHOTO_UNSUPPORTED_TYPE_MESSAGE)

    size_kb = min(MAX_PHOTO_SIZE_KB, max(1, math.ceil(len(raw_bytes) / 1024)))
    return ValidatedPhoto(
        filename=safe_name,
        content=raw_bytes,
        file_type=resolved_type,
        file_size_kb=size_kb,
        mime_type=mime_type,
    )


def _parse_cloudinary_url(raw_url: str) -> tuple[str, str, str]:
    """Parse cloudinary://<api_key>:<api_secret>@<cloud_name> and return (cloud_name, api_key, api_secret)."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise PhotoUploadError("missing_config", PHOTO_UPLOAD_FAILED_MESSAGE)
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "cloudinary" or not parsed.hostname or not parsed.username or not parsed.password:
        raise PhotoUploadError("invalid_config", PHOTO_UPLOAD_FAILED_MESSAGE)
    return (
        parsed.hostname,
        urllib.parse.unquote(parsed.username),
        urllib.parse.unquote(parsed.password),
    )


def _encode_multipart_formdata(
    fields: dict[str, str],
    file_field: tuple[str, str, str, bytes],
) -> tuple[bytes, str]:
    """Encode multipart/form-data payload using pure stdlib bytes assembly."""
    boundary = f"----CPUServiceRequestBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for key, val in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
        chunks.append(f"{val}\r\n".encode("utf-8"))

    field_name, filename, content_type, file_bytes = file_field
    safe_filename = filename.replace('"', "_")
    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_filename}"\r\n'.encode("utf-8")
    )
    chunks.append(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def upload_photo_to_cloudinary(
    validated: ValidatedPhoto,
    *,
    folder: str = "service_requests",
) -> str:
    """Upload a ValidatedPhoto to Cloudinary via signed HTTPS REST call and return its secure_url (FR-016, NFR-003)."""
    raw_cloudinary_url = str(getattr(settings, "CLOUDINARY_URL", "") or "")
    cloud_name, api_key, api_secret = _parse_cloudinary_url(raw_cloudinary_url)

    timestamp = str(int(time.time()))
    params_to_sign = f"folder={folder}&timestamp={timestamp}"
    signature = hashlib.sha1(f"{params_to_sign}{api_secret}".encode("utf-8")).hexdigest()

    body, content_type = _encode_multipart_formdata(
        fields={
            "api_key": api_key,
            "folder": folder,
            "timestamp": timestamp,
            "signature": signature,
        },
        file_field=("file", validated.filename, validated.mime_type, validated.content),
    )
    endpoint = f"https://api.cloudinary.com/v1_1/{cloud_name}/image/upload"
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": content_type, "Accept": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=CLOUDINARY_UPLOAD_TIMEOUT_SECONDS) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        logger.exception("Cloudinary photo upload failed", extra={"filename": validated.filename})
        raise PhotoUploadError("upload_failed", PHOTO_UPLOAD_FAILED_MESSAGE) from exc

    secure_url = payload.get("secure_url") or payload.get("url") if isinstance(payload, dict) else None
    if not isinstance(secure_url, str) or not secure_url.startswith(("https://", "http://")):
        logger.error("Cloudinary upload response missing secure_url", extra={"filename": validated.filename})
        raise PhotoUploadError("upload_failed", PHOTO_UPLOAD_FAILED_MESSAGE)

    return secure_url[:500]
