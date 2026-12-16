"""Digital evidence integrity, SHA-256 verification, metadata extraction, and audit logging."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from PIL import ExifTags, Image
from sqlmodel import Session, select

from models import AuditLog, EvidenceArtifact, MediaFile


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_sha256(file_path: str) -> Optional[str]:
    """Compute SHA-256 hex digest of a file in read-only mode without altering it."""
    if not file_path or not os.path.isfile(file_path):
        return None
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def extract_media_metadata(file_path: str) -> Dict[str, Any]:
    """Extract factual filesystem and image metadata without fabricating missing fields."""
    metadata: Dict[str, Any] = {
        "file_size": None,
        "sha256_hash": None,
        "mime_type": None,
        "width": None,
        "height": None,
        "exif_json": None,
        "modified_time": None,
    }
    if not file_path or not os.path.isfile(file_path):
        return metadata

    stat_info = os.stat(file_path)
    metadata["file_size"] = int(stat_info.st_size)
    metadata["modified_time"] = datetime.fromtimestamp(
        stat_info.st_mtime, tz=timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    metadata["sha256_hash"] = compute_sha256(file_path)

    guessed_mime, _ = mimetypes.guess_type(file_path)
    metadata["mime_type"] = guessed_mime or "application/octet-stream"

    ext = os.path.splitext(file_path)[1].lower()
    if ext in {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff"}:
        try:
            with Image.open(file_path) as img:
                metadata["width"], metadata["height"] = img.size
                if img.format and not guessed_mime:
                    metadata["mime_type"] = f"image/{img.format.lower()}"

                exif_raw = img.getexif()
                if exif_raw:
                    exif_dict: Dict[str, Any] = {}
                    for tag_id, value in exif_raw.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        if isinstance(value, bytes):
                            try:
                                value = value.decode("utf-8", errors="replace")
                            except Exception:
                                value = repr(value)
                        elif not isinstance(value, (str, int, float, bool)):
                            value = str(value)
                        exif_dict[str(tag_name)] = value
                    if exif_dict:
                        metadata["exif_json"] = json.dumps(exif_dict, ensure_ascii=False)
        except Exception:
            # Non-decodable or truncated image; preserve filesystem facts only
            pass

    return metadata


def log_audit_event(
    session: Session,
    action: str,
    category: str = "system",
    target: str = "",
    details: str = "",
    status: str = "success",
    actor: str = "Investigator",
    case_id: Optional[int] = None,
    commit: bool = True,
) -> AuditLog:
    """Record a forensic chain-of-custody or investigation event in AuditLog."""
    entry = AuditLog(
        timestamp=utc_now_iso(),
        action=action,
        category=category,
        actor=actor,
        target=target or None,
        details=details or None,
        status=status,
        case_id=case_id,
    )
    session.add(entry)
    if commit:
        session.commit()
        session.refresh(entry)
    return entry


def record_evidence_artifact(
    session: Session,
    file_path: str,
    relative_path: str,
    artifact_type: str,
    case_id: Optional[int] = None,
) -> Optional[EvidenceArtifact]:
    """Compute SHA-256 and store an immutable baseline EvidenceArtifact record."""
    if not os.path.isfile(file_path):
        return None
    sha256_hex = compute_sha256(file_path)
    if not sha256_hex:
        return None
    file_size = os.path.getsize(file_path)
    now_iso = utc_now_iso()

    artifact = EvidenceArtifact(
        case_id=case_id,
        file_path=os.path.normpath(file_path),
        relative_path=relative_path.replace("\\", "/"),
        artifact_type=artifact_type,
        file_size=int(file_size),
        sha256_hash=sha256_hex,
        imported_at=now_iso,
        last_verified_at=now_iso,
        integrity_status="verified",
    )
    session.add(artifact)
    return artifact


def verify_case_integrity(
    session: Session,
    case_id: Optional[int] = None,
    actor: str = "Investigator",
) -> Dict[str, Any]:
    """Verify every recorded EvidenceArtifact on disk against its stored SHA-256 hash."""
    stmt = select(EvidenceArtifact)
    if case_id is not None:
        stmt = stmt.where(EvidenceArtifact.case_id == case_id)
    artifacts = session.exec(stmt).all()

    now_iso = utc_now_iso()
    results: List[Dict[str, Any]] = []
    counts = {"verified": 0, "modified": 0, "missing": 0, "total": len(artifacts)}

    for art in artifacts:
        current_hash = compute_sha256(art.file_path)
        if current_hash is None:
            status = "missing"
            current_size = None
            counts["missing"] += 1
        elif current_hash == art.sha256_hash:
            status = "verified"
            current_size = os.path.getsize(art.file_path)
            counts["verified"] += 1
        else:
            status = "modified"
            current_size = os.path.getsize(art.file_path)
            counts["modified"] += 1

        art.integrity_status = status
        art.last_verified_at = now_iso
        session.add(art)

        results.append(
            {
                "id": art.id,
                "relative_path": art.relative_path,
                "artifact_type": art.artifact_type,
                "expected_sha256": art.sha256_hash,
                "actual_sha256": current_hash or "FILE_MISSING",
                "expected_size": art.file_size,
                "actual_size": current_size,
                "status": status,
                "verified_at": now_iso,
            }
        )

    # Also verify media files that might not have an EvidenceArtifact entry (legacy DBs)
    media_stmt = select(MediaFile)
    if case_id is not None:
        media_stmt = media_stmt.where(MediaFile.case_id == case_id)
    media_files = session.exec(media_stmt).all()
    tracked_paths = {os.path.normpath(a.file_path) for a in artifacts}
    for media in media_files:
        if media.file_path and media.sha256_hash:
            norm = os.path.normpath(media.file_path)
            if norm not in tracked_paths:
                actual = compute_sha256(media.file_path)
                status = "missing" if actual is None else ("verified" if actual == media.sha256_hash else "modified")
                counts["total"] += 1
                counts[status] += 1
                results.append(
                    {
                        "id": None,
                        "relative_path": media.filename or norm,
                        "artifact_type": "media",
                        "expected_sha256": media.sha256_hash,
                        "actual_sha256": actual or "FILE_MISSING",
                        "expected_size": media.file_size or 0,
                        "actual_size": os.path.getsize(media.file_path) if actual else None,
                        "status": status,
                        "verified_at": now_iso,
                    }
                )

    overall = "verified"
    if counts["modified"] > 0:
        overall = "compromised"
    elif counts["missing"] > 0:
        overall = "incomplete"
    elif counts["total"] == 0:
        overall = "unverified"

    log_audit_event(
        session=session,
        action="SHA-256 Integrity Verification",
        category="integrity",
        target=f"case_id={case_id}" if case_id is not None else "all_artifacts",
        details=(
            f"Verified={counts['verified']}, Modified={counts['modified']}, "
            f"Missing={counts['missing']}, Total={counts['total']}"
        ),
        status="warning" if overall in {"compromised", "incomplete"} else "success",
        actor=actor,
        case_id=case_id,
        commit=False,
    )
    session.commit()

    return {
        "overall_status": overall,
        "counts": counts,
        "verified_at": now_iso,
        "items": results,
    }


def safe_extract_ufdr_zip(zip_path_or_file: Any, dest_dir: str) -> str:
    """Safely extract a UFDR ZIP archive preventing path traversal (Zip-Slip)."""
    os.makedirs(dest_dir, exist_ok=True)
    dest_root = Path(dest_dir).resolve()

    with zipfile.ZipFile(zip_path_or_file, "r") as zf:
        for member in zf.infolist():
            member_path = (dest_root / member.filename).resolve()
            if not str(member_path).startswith(str(dest_root)):
                raise ValueError(f"Unsafe archive entry path detected: {member.filename}")
        zf.extractall(dest_root)

    # If zip contained a single top-level UFDR folder (with ufdr_manifest.json or messages/), return it
    entries = [p for p in dest_root.iterdir() if not p.name.startswith("__MACOSX")]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        if (inner / "ufdr_manifest.json").exists() or (inner / "messages").exists():
            return str(inner)
    return str(dest_root)
