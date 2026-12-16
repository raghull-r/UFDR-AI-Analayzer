"""UFDR extraction folder ingestion with SHA-256 evidence hashing and forensic pre-scoring."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Optional

from sqlmodel import Session, delete, select

from forensic_analytics import score_dataset_forensics
from forensic_integrity import (
    extract_media_metadata,
    log_audit_event,
    record_evidence_artifact,
)
from models import (
    Call,
    Case,
    Contact,
    EvidenceArtifact,
    Incident,
    LocationLog,
    MediaFile,
    Message,
    WifiLog,
    ensure_schema,
    get_engine,
)

IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff")
VIDEO_EXTS = (".mp4", ".avi", ".mov", ".mkv", ".wmv", ".txt")


def _clear_case_records(session: Session, case_id: int) -> None:
    """Remove existing records belonging to a specific case before re-ingesting."""
    for model in (
        MediaFile,
        Message,
        Call,
        Contact,
        LocationLog,
        WifiLog,
        Incident,
        EvidenceArtifact,
    ):
        session.exec(delete(model).where(model.case_id == case_id))
    session.flush()


def ingest_from_folder(
    folder: str,
    case_name: Optional[str] = None,
    replace_existing: bool = True,
    actor: str = "Investigator",
) -> Dict[str, Any]:
    """Ingest a UFDR extraction folder into SQLite with full integrity hashing."""
    if not os.path.isdir(folder):
        raise FileNotFoundError(f"UFDR source folder not found: {folder}")

    engine = get_engine()
    ensure_schema(engine)
    norm_folder = os.path.normpath(os.path.abspath(folder))

    summary: Dict[str, Any] = {
        "case_id": None,
        "case_name": None,
        "contacts": 0,
        "messages": 0,
        "calls": 0,
        "media": 0,
        "locations": 0,
        "wifi": 0,
        "incidents": 0,
        "artifacts": 0,
    }

    with Session(engine) as sess:
        # 1. Read manifest if present
        manifest_path = os.path.join(folder, "ufdr_manifest.json")
        manifest: Dict[str, Any] = {}
        if os.path.isfile(manifest_path):
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

        resolved_name = case_name or (
            f"{manifest.get('device_name', os.path.basename(norm_folder))} - {manifest.get('owner', 'Unknown Owner')}"
            if manifest
            else os.path.basename(norm_folder)
        )

        # Reuse or create Case
        existing_case = None
        if replace_existing:
            existing_case = sess.exec(
                select(Case).where(Case.source_folder == norm_folder)
            ).first()
            if existing_case is None and case_name is None:
                existing_case = sess.exec(
                    select(Case).where(Case.case_name == resolved_name)
                ).first()

        if existing_case:
            case = existing_case
            _clear_case_records(sess, case.id)
            case.device_name = manifest.get("device_name", case.device_name)
            case.owner = manifest.get("owner", case.owner)
            case.extraction_date = manifest.get("extraction_date", case.extraction_date)
            case.notes = manifest.get("notes", case.notes)
            case.source_folder = norm_folder
        else:
            case = Case(
                case_name=resolved_name,
                device_name=manifest.get("device_name"),
                owner=manifest.get("owner"),
                extraction_date=manifest.get("extraction_date"),
                source_folder=norm_folder,
                notes=manifest.get("notes"),
                status="active",
            )
            sess.add(case)
            sess.flush()

        summary["case_id"] = case.id
        summary["case_name"] = case.case_name

        if os.path.isfile(manifest_path):
            if record_evidence_artifact(sess, manifest_path, "ufdr_manifest.json", "manifest", case.id):
                summary["artifacts"] += 1

        # 2. Contacts
        contacts_path = os.path.join(folder, "contacts", "contacts.json")
        if os.path.isfile(contacts_path):
            try:
                with open(contacts_path, "r", encoding="utf-8") as f:
                    contacts = json.load(f)
                for c in contacts:
                    sess.add(
                        Contact(
                            name=c.get("name"),
                            phone=c.get("phone"),
                            email=c.get("email"),
                            notes=c.get("notes"),
                            case_id=case.id,
                        )
                    )
                summary["contacts"] = len(contacts)
                if record_evidence_artifact(sess, contacts_path, "contacts/contacts.json", "contacts", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(contacts)} contacts")
            except Exception as e:
                print(f"Contacts error: {e}")

        # 3. Messages (preserve source & attachments and build attachment->message_id map)
        attachment_to_msg_id: Dict[str, int] = {}
        messages_path = os.path.join(folder, "messages", "messages.json")
        if os.path.isfile(messages_path):
            try:
                with open(messages_path, "r", encoding="utf-8") as f:
                    messages = json.load(f)
                for m in messages:
                    att_list = m.get("attachments") or []
                    att_json = json.dumps(att_list) if att_list else None
                    msg_obj = Message(
                        timestamp=m.get("timestamp"),
                        sender=m.get("sender"),
                        receiver=m.get("receiver"),
                        body=m.get("body"),
                        source=m.get("source"),
                        attachments=att_json,
                        case_id=case.id,
                    )
                    sess.add(msg_obj)
                    sess.flush()
                    for rel_att in att_list:
                        norm_att = str(rel_att).replace("\\", "/").lstrip("./")
                        attachment_to_msg_id.setdefault(norm_att, msg_obj.id)
                summary["messages"] = len(messages)
                if record_evidence_artifact(sess, messages_path, "messages/messages.json", "messages", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(messages)} messages")
            except Exception as e:
                print(f"Messages error: {e}")

        # 4. Calls (preserve call type)
        calls_path = os.path.join(folder, "calls", "call_log.json")
        if os.path.isfile(calls_path):
            try:
                with open(calls_path, "r", encoding="utf-8") as f:
                    calls = json.load(f)
                for c in calls:
                    sess.add(
                        Call(
                            timestamp=c.get("timestamp"),
                            caller=c.get("caller"),
                            callee=c.get("callee"),
                            duration=int(c.get("duration") or 0),
                            type=c.get("type"),
                            case_id=case.id,
                        )
                    )
                summary["calls"] = len(calls)
                if record_evidence_artifact(sess, calls_path, "calls/call_log.json", "calls", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(calls)} calls")
            except Exception as e:
                print(f"Calls error: {e}")

        # 5. System Logs: Location & Wi-Fi
        loc_path = os.path.join(folder, "system", "location_log.json")
        if os.path.isfile(loc_path):
            try:
                with open(loc_path, "r", encoding="utf-8") as f:
                    locations = json.load(f)
                for loc in locations:
                    sess.add(
                        LocationLog(
                            timestamp=loc.get("timestamp"),
                            latitude=loc.get("latitude"),
                            longitude=loc.get("longitude"),
                            source="system/location_log.json",
                            case_id=case.id,
                        )
                    )
                summary["locations"] = len(locations)
                if record_evidence_artifact(sess, loc_path, "system/location_log.json", "system_log", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(locations)} location records")
            except Exception as e:
                print(f"Location log error: {e}")

        wifi_path = os.path.join(folder, "system", "wifi_log.json")
        if os.path.isfile(wifi_path):
            try:
                with open(wifi_path, "r", encoding="utf-8") as f:
                    wifi_entries = json.load(f)
                for w in wifi_entries:
                    sess.add(
                        WifiLog(
                            timestamp=w.get("timestamp"),
                            ssid=w.get("ssid"),
                            bssid=w.get("bssid"),
                            case_id=case.id,
                        )
                    )
                summary["wifi"] = len(wifi_entries)
                if record_evidence_artifact(sess, wifi_path, "system/wifi_log.json", "system_log", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(wifi_entries)} Wi-Fi records")
            except Exception as e:
                print(f"Wi-Fi log error: {e}")

        # 6. Pre-flagged Incidents
        incidents_path = os.path.join(folder, "incidents.json")
        if os.path.isfile(incidents_path):
            try:
                with open(incidents_path, "r", encoding="utf-8") as f:
                    incidents = json.load(f)
                for inc in incidents:
                    phones = inc.get("related_phones")
                    sess.add(
                        Incident(
                            external_id=inc.get("id"),
                            timestamp=inc.get("timestamp"),
                            incident_type=inc.get("type"),
                            detail=inc.get("detail"),
                            related_phones=json.dumps(phones) if phones else None,
                            location=inc.get("location"),
                            media_ref=inc.get("media"),
                            risk_level="critical" if "suspicious" in str(inc.get("type", "")) or "fraud" in str(inc.get("type", "")) else "high",
                            case_id=case.id,
                        )
                    )
                summary["incidents"] = len(incidents)
                if record_evidence_artifact(sess, incidents_path, "incidents.json", "incidents", case.id):
                    summary["artifacts"] += 1
                print(f"Imported {len(incidents)} incident alerts")
            except Exception as e:
                print(f"Incidents error: {e}")

        # 7. Media Files (Images & Videos with metadata + SHA-256)
        media_dir = os.path.join(folder, "media")
        if os.path.isdir(media_dir):
            for subdir, media_type, exts in (
                ("images", "image", IMAGE_EXTS),
                ("videos", "video", VIDEO_EXTS),
            ):
                target_dir = os.path.join(media_dir, subdir)
                if not os.path.isdir(target_dir):
                    continue
                for filename in sorted(os.listdir(target_dir)):
                    if not filename.lower().endswith(exts):
                        continue
                    file_path = os.path.normpath(os.path.join(target_dir, filename))
                    rel_path = f"media/{subdir}/{filename}"
                    meta = extract_media_metadata(file_path)
                    linked_msg_id = attachment_to_msg_id.get(rel_path)

                    media_obj = MediaFile(
                        filename=filename,
                        file_type=media_type,
                        file_path=file_path,
                        message_id=linked_msg_id,
                        file_size=meta["file_size"],
                        sha256_hash=meta["sha256_hash"],
                        mime_type=meta["mime_type"],
                        width=meta["width"],
                        height=meta["height"],
                        exif_json=meta["exif_json"],
                        modified_time=meta["modified_time"],
                        case_id=case.id,
                    )
                    sess.add(media_obj)
                    summary["media"] += 1
                    if record_evidence_artifact(sess, file_path, rel_path, f"media_{media_type}", case.id):
                        summary["artifacts"] += 1
            print(f"Imported {summary['media']} media files")

        # Update case counts
        case.total_contacts = summary["contacts"]
        case.total_messages = summary["messages"]
        case.total_calls = summary["calls"]
        case.total_media = summary["media"]
        sess.add(case)
        sess.commit()

        # 8. Run deterministic forensic risk & pattern scoring
        score_dataset_forensics(sess, case_id=case.id, overwrite_ai=False)

        # 9. Audit log
        log_audit_event(
            session=sess,
            action="UFDR Extraction Imported",
            category="ingestion",
            target=case.case_name,
            details=(
                f"Contacts={summary['contacts']}, Messages={summary['messages']}, "
                f"Calls={summary['calls']}, Media={summary['media']}, "
                f"Locations={summary['locations']}, Incidents={summary['incidents']}, "
                f"ArtifactsHashed={summary['artifacts']}"
            ),
            status="success",
            actor=actor,
            case_id=case.id,
        )

    return summary


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python ingest_ufdr.py <folder>")
        sys.exit(1)
    result = ingest_from_folder(sys.argv[1])
    print(f"Import completed! Summary: {result}")
