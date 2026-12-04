"""Integration tests for STIX 2.1 email observable handoff (task 784).

These tests exercise the full forensic handoff path for email observables:

  local RFC 5322/MIME materials (``stix2/test/v21/data/email/``)
    -> decode with the standard-library ``email`` parser
    -> construct ``email-message`` / ``email-mime-component`` /
       ``email-addr`` / ``artifact`` STIX 2.1 objects
    -> assemble a ``Bundle`` and serialize it
    -> re-read the Bundle with ``stix2.parse``
    -> resolve every reference inside the re-read Bundle
    -> verify body organization and attachment-evidence correspondence
       against the original content sources.

The expected behaviour is taken from the STIX 2.1 OASIS Standard,
section 6.6 ("Email Message Object" / "Email MIME Component Type"), not
from the library's own validator.  In particular,
:func:`validate_email_bundle` works on plain JSON dictionaries (the exact
bytes produced by ``Bundle.serialize()`` parsed with ``json``) and
independently enforces:

* ``is_multipart=false``  -> ``body`` only, never ``body_multipart``;
* ``is_multipart=true``   -> ``body_multipart`` only, never message ``body``;
* every MIME component carries ``body`` (textual parts, decoded Unicode) or
  ``body_raw_ref`` (non-textual parts -> ``artifact``/``file``), and the
  two are not mixed against the part media type;
* every email reference (``from_ref``/``sender_ref``/``to_refs``/
  ``cc_refs``/``bcc_refs``/``raw_email_ref``/``body_raw_ref``) has the
  required target type and resolves inside the Bundle;
* artifact ``payload_bin``/``hashes`` still reproduce the original part
  bytes after the serialize -> re-read cycle;
* the ordered component roles (alternative body renderings vs text
  attachment vs binary attachments vs inline evidence) match
  ``manifest.json`` and the shipped original payload files.

Combinations that violate the email contract are rejected in two layers:
the library's own construction/parse checks for the structural rules it
already implements, and the independent contract oracle for semantic,
cross-object conflicts that a structure-only parser would accept
(dangling/mistyped/cross-wired references, role swaps, tampered evidence).
"""

from __future__ import annotations

import base64
import binascii
import copy
from dataclasses import dataclass
from datetime import datetime
from email.parser import BytesParser
from email.policy import default as default_policy
import email.utils
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable

import pytest

import stix2
from stix2.exceptions import (
    AtLeastOnePropertyError, DependentPropertiesError, InvalidValueError,
)
from stix2.v21 import (
    Artifact, Bundle, EmailAddress, EmailMessage, EmailMIMEComponent,
)

DATA_DIR = Path(__file__).resolve().parent / "data" / "email"
MANIFEST_PATH = DATA_DIR / "manifest.json"

# A fixed Bundle id keeps the constructed, serialized representations
# deterministic across repeated builds.
BUNDLE_ID = "bundle--78400000-0000-4000-8000-0000000000ff"

MANIFEST: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
EMAIL_ENTRIES = {entry["file"]: entry for entry in MANIFEST["emails"]}
MULTIPART_ENTRY = EMAIL_ENTRIES["case-784-multipart.eml"]
PLAIN_ENTRY = EMAIL_ENTRIES["case-784-plain.eml"]

# ---------------------------------------------------------------------------
# Local email material decoding
# ---------------------------------------------------------------------------


@dataclass
class ParsedPart:
    index: int
    media_type: str
    content_type_header: str | None
    content_disposition_header: str | None
    content_id: str | None
    payload: bytes
    text: str


@dataclass
class ParsedEmail:
    path: Path
    raw: bytes
    parts: list[ParsedPart]
    received_lines: list[str]
    additional_headers: dict[str, list[str]]
    date: datetime


def entry_for(filename: str) -> dict[str, Any]:
    return EMAIL_ENTRIES[filename]


def parse_email_material(entry: dict[str, Any]) -> ParsedEmail:
    """Decode a shipped ``.eml`` fixture into ordered leaf MIME parts.

    Uses the stdlib parser only; this mirrors what a forensic ingestion
    step would extract before STIX encapsulation.
    """
    path = DATA_DIR / entry["file"]
    raw = path.read_bytes()
    message = BytesParser(policy=default_policy).parsebytes(raw)

    # ``walk()`` yields the root and every multipart container too; the STIX
    # ``body_multipart`` list models the leaf MIME components in DFS order.
    leaf_parts = [part for part in message.walk() if not part.is_multipart()]

    parts: list[ParsedPart] = []
    for index, part in enumerate(leaf_parts):
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset)
        except (LookupError, UnicodeDecodeError):
            text = payload.decode("utf-8", errors="replace")

        content_type = part.get("Content-Type")
        disposition = part.get("Content-Disposition")
        content_id = part.get("Content-ID")
        parts.append(
            ParsedPart(
                index=index,
                media_type=part.get_content_type(),
                content_type_header=str(content_type) if content_type is not None else None,
                content_disposition_header=str(disposition) if disposition is not None else None,
                content_id=str(content_id) if content_id is not None else None,
                payload=payload,
                text=text,
            )
        )

    received_lines = [str(value) for value in (message.get_all("Received") or [])]

    # Headers with dedicated STIX properties are not duplicated in
    # additional_header_fields (STIX 2.1 section 6.6.1).
    dedicated_headers = {
        "date",
        "content-type",
        "from",
        "sender",
        "to",
        "cc",
        "bcc",
        "subject",
        "message-id",
        "received",
    }
    additional_headers: dict[str, list[str]] = {}
    for name, value in message.items():
        if name.lower() in dedicated_headers:
            continue
        additional_headers.setdefault(name, []).append(str(value))

    date = email.utils.parsedate_to_datetime(str(message["Date"]))
    return ParsedEmail(
        path=path,
        raw=raw,
        parts=parts,
        received_lines=received_lines,
        additional_headers=additional_headers,
        date=date,
    )


# ---------------------------------------------------------------------------
# Fixture -> STIX 2.1 Bundle construction
# ---------------------------------------------------------------------------


class DeterministicIdAllocator:
    """Issue stable, syntactically valid STIX identifiers per build."""

    def __init__(self, email_slot: int):
        self.email_slot = email_slot
        self._counter = 0

    def next_id(self, type_prefix: str) -> str:
        self._counter += 1
        return (
            f"{type_prefix}--78400000-000{self.email_slot}-4000-8000"
            f"-{self._counter:012x}"
        )


@dataclass
class BuiltEmailBundle:
    entry: dict[str, Any]
    parsed: ParsedEmail
    bundle: Bundle
    email: EmailMessage
    objects_by_id: dict[str, stix2.STIXObject]


def build_email_bundle(entry: dict[str, Any], email_slot: int = 0) -> BuiltEmailBundle:
    """Construct the STIX 2.1 Bundle that represents a local email material.

    The mapping follows the STIX 2.1 email contract:

    * header mailboxes become ``email-addr`` objects referenced by the
      message (from/sender/to/cc);
    * the complete ``.eml`` bytes become a ``message/rfc822`` Artifact
      referenced by ``raw_email_ref``;
    * textual leaf parts become embedded ``email-mime-component`` objects
      carrying decoded Unicode ``body``;
    * non-textual leaf parts become Artifacts (base64 ``payload_bin`` plus
      SHA-256) referenced by the component's ``body_raw_ref``;
    * the Content-Disposition header (and therefore the attachment/inline
      role) is preserved verbatim on every component.
    """
    parsed = parse_email_material(entry)
    expected = entry["expected"]
    ids = DeterministicIdAllocator(email_slot)
    related_objects: list[stix2.STIXObject] = []

    def make_email_address(spec: dict[str, Any]) -> str:
        kwargs: dict[str, Any] = {
            "id": ids.next_id("email-addr"),
            "value": spec["address"],
        }
        if spec.get("display_name"):
            kwargs["display_name"] = spec["display_name"]
        address = EmailAddress(**kwargs)
        related_objects.append(address)
        return address.id

    from_ref = make_email_address(expected["from"])
    sender_ref = (
        make_email_address(expected["sender"]) if expected.get("sender") else None
    )
    to_refs = [make_email_address(spec) for spec in expected.get("to", [])]
    cc_refs = [make_email_address(spec) for spec in expected.get("cc", [])]

    raw_artifact = Artifact(
        id=ids.next_id("artifact"),
        mime_type=expected["raw_email"]["artifact_mime_type"],
        payload_bin=base64.b64encode(parsed.raw).decode("ascii"),
        hashes={"SHA-256": entry["raw_sha256"]},
    )
    related_objects.append(raw_artifact)

    email_kwargs: dict[str, Any] = {
        "id": ids.next_id("email-message"),
        "is_multipart": expected["is_multipart"],
        "date": parsed.date,
        "content_type": expected["content_type_header"],
        "from_ref": from_ref,
        "subject": expected["subject"],
        "message_id": expected["message_id"],
        "received_lines": parsed.received_lines,
        "additional_header_fields": parsed.additional_headers,
        "raw_email_ref": raw_artifact.id,
    }
    if sender_ref is not None:
        email_kwargs["sender_ref"] = sender_ref
    if to_refs:
        email_kwargs["to_refs"] = to_refs
    if cc_refs:
        email_kwargs["cc_refs"] = cc_refs

    if expected["is_multipart"]:
        if len(parsed.parts) != len(expected["parts"]):
            raise AssertionError("decoded leaf parts do not match manifest part count")
        components: list[EmailMIMEComponent] = []
        for part, part_expected in zip(parsed.parts, expected["parts"]):
            component_kwargs: dict[str, Any] = {}
            if part.content_type_header is not None:
                component_kwargs["content_type"] = part.content_type_header
            if part.content_disposition_header is not None:
                component_kwargs["content_disposition"] = (
                    part.content_disposition_header
                )

            if part.media_type.startswith("text/") or not part.media_type:
                # STIX 2.1 6.6.2.1: body holds the decoded Unicode contents
                # of text/* (and content-type-less) MIME parts.
                component_kwargs["body"] = part.text
            else:
                # Non-textual parts travel as Artifact evidence.
                artifact = Artifact(
                    id=ids.next_id("artifact"),
                    mime_type=part.media_type,
                    payload_bin=base64.b64encode(part.payload).decode("ascii"),
                    hashes={
                        "SHA-256": hashlib.sha256(part.payload).hexdigest(),
                    },
                )
                related_objects.append(artifact)
                component_kwargs["body_raw_ref"] = artifact.id

            components.append(EmailMIMEComponent(**component_kwargs))

        email_kwargs["body_multipart"] = components
    else:
        # A single-part message carries its body in the message-level
        # ``body`` property and has no body_multipart list.
        email_kwargs["body"] = parsed.parts[0].text

    email_message = EmailMessage(**email_kwargs)
    bundle = Bundle(id=BUNDLE_ID, objects=[email_message, *related_objects])
    objects_by_id = {obj.id: obj for obj in bundle.objects}
    return BuiltEmailBundle(
        entry=entry,
        parsed=parsed,
        bundle=bundle,
        email=email_message,
        objects_by_id=objects_by_id,
    )


def serialized_bundle_doc(built: BuiltEmailBundle) -> dict[str, Any]:
    """Serialize a built Bundle and re-parse it as plain JSON (no STIX)."""
    return json.loads(built.bundle.serialize())


# ---------------------------------------------------------------------------
# Independent STIX 2.1 email contract oracle (plain JSON, spec-derived)
# ---------------------------------------------------------------------------


class EmailContractError(AssertionError):
    """Raised when an email Bundle representation violates the STIX contract."""


_ID_PATTERN = re.compile(
    r"^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}"
    r"-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_SCALAR_REF_TARGETS = {
    "from_ref": {"email-addr"},
    "sender_ref": {"email-addr"},
    "raw_email_ref": {"artifact"},
}
_LIST_REF_TARGETS = {
    "to_refs": {"email-addr"},
    "cc_refs": {"email-addr"},
    "bcc_refs": {"email-addr"},
}


def _check_ref(
    ref: Any,
    allowed_types: set[str],
    by_id: dict[str, dict[str, Any]],
    where: str,
    problems: list[str],
) -> None:
    if not isinstance(ref, str) or not _ID_PATTERN.match(ref):
        problems.append(
            f"{where}: {ref!r} is not a valid STIX identifier "
            "'<object-type>--<UUID>'"
        )
        return
    prefix = ref.split("--", 1)[0]
    if prefix not in allowed_types:
        problems.append(
            f"{where}: reference {ref!r} has type prefix {prefix!r}; "
            f"expected one of {sorted(allowed_types)}"
        )
        return
    target = by_id.get(ref)
    if target is None:
        problems.append(
            f"{where}: reference {ref!r} does not resolve to any object "
            "in the Bundle"
        )
    elif target.get("type") not in allowed_types:
        problems.append(
            f"{where}: {ref!r} resolves to object type "
            f"{target.get('type')!r}; expected one of {sorted(allowed_types)}"
        )


def _check_artifact_integrity(
    artifact: dict[str, Any], problems: list[str]
) -> None:
    artifact_id = artifact.get("id", "<missing-id>")
    decoded: bytes | None = None
    payload_bin = artifact.get("payload_bin")
    if payload_bin is not None:
        if not isinstance(payload_bin, str):
            problems.append(
                f"artifact {artifact_id}: payload_bin must be a base64 string"
            )
        else:
            try:
                decoded = base64.b64decode(payload_bin, validate=True)
            except (binascii.Error, ValueError):
                problems.append(
                    f"artifact {artifact_id}: payload_bin is not valid base64"
                )

    hashes = artifact.get("hashes") or {}
    sha256 = hashes.get("SHA-256")
    if sha256 is not None:
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            problems.append(f"artifact {artifact_id}: SHA-256 hash is malformed")
        elif decoded is not None and hashlib.sha256(decoded).hexdigest() != sha256.lower():
            problems.append(
                f"artifact {artifact_id}: SHA-256 does not match decoded "
                "payload_bin content"
            )


def _check_mime_component(
    component: Any,
    index: int,
    by_id: dict[str, dict[str, Any]],
    message_where: str,
    problems: list[str],
) -> None:
    where = f"{message_where}.body_multipart[{index}]"
    if not isinstance(component, dict):
        problems.append(f"{where}: email-mime-component must be a JSON object")
        return

    has_body = isinstance(component.get("body"), str) and component["body"] != ""
    has_raw_ref = bool(component.get("body_raw_ref"))
    if not has_body and not has_raw_ref:
        problems.append(
            f"{where}: email-mime-component must include at least one of "
            "'body' or 'body_raw_ref' (STIX 2.1 section 6.6.2)"
        )

    content_type = component.get("content_type") or ""
    media_type = content_type.split(";", 1)[0].strip().lower()
    textual = media_type.startswith("text/") or media_type == ""

    if textual:
        if not has_body:
            problems.append(
                f"{where}: textual component (content_type={content_type!r}) "
                "must carry decoded Unicode content in 'body'"
            )
        if has_raw_ref:
            problems.append(
                f"{where}: textual component (content_type={content_type!r}) "
                "must not use 'body_raw_ref'; body_raw_ref is specified for "
                "non-textual MIME parts (section 6.6.2.1)"
            )
    else:
        if not has_raw_ref:
            problems.append(
                f"{where}: non-textual component (content_type={content_type!r}) "
                "must carry 'body_raw_ref' to an artifact/file preserving the "
                "part bytes"
            )
        if has_body:
            problems.append(
                f"{where}: non-textual component (content_type={content_type!r}) "
                "must not carry inline 'body' instead of a content reference"
            )

    if has_raw_ref:
        _check_ref(
            component["body_raw_ref"],
            {"artifact", "file"},
            by_id,
            f"{where}.body_raw_ref",
            problems,
        )


def _check_email_message(
    email_message: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
    problems: list[str],
) -> None:
    where = f"email-message {email_message.get('id', '?')}"

    if not _ID_PATTERN.match(str(email_message.get("id", ""))):
        problems.append(f"{where}: id must be '<type>--<UUID>'")

    is_multipart = email_message.get("is_multipart")
    if not isinstance(is_multipart, bool):
        problems.append(
            f"{where}: 'is_multipart' is required and must be a boolean"
        )
        return

    if is_multipart is False:
        if "body_multipart" in email_message:
            problems.append(
                f"{where}: is_multipart=false but 'body_multipart' is present; "
                "STIX 2.1 section 6.6.1 states body_multipart MUST NOT be used "
                "if is_multipart is false"
            )
        body = email_message.get("body")
        if not isinstance(body, str) or not body:
            problems.append(
                f"{where}: a non-multipart email must carry a non-empty "
                "string 'body'"
            )
    else:
        if "body" in email_message:
            problems.append(
                f"{where}: is_multipart=true but 'body' is present; STIX 2.1 "
                "section 6.6.1 states body MUST NOT be used if is_multipart "
                "is true"
            )
        components = email_message.get("body_multipart")
        if not isinstance(components, list) or not components:
            problems.append(
                f"{where}: a multipart email must carry a non-empty "
                "'body_multipart' list"
            )
        else:
            for index, component in enumerate(components):
                _check_mime_component(
                    component, index, by_id, where, problems
                )

    for property_name, allowed_types in _SCALAR_REF_TARGETS.items():
        if property_name in email_message and email_message[property_name] is not None:
            _check_ref(
                email_message[property_name],
                allowed_types,
                by_id,
                f"{where}.{property_name}",
                problems,
            )

    for property_name, allowed_types in _LIST_REF_TARGETS.items():
        references = email_message.get(property_name)
        if references is None:
            continue
        if not isinstance(references, list):
            problems.append(f"{where}.{property_name} must be a list of identifiers")
            continue
        for index, reference in enumerate(references):
            _check_ref(
                reference,
                allowed_types,
                by_id,
                f"{where}.{property_name}[{index}]",
                problems,
            )

    additional_headers = email_message.get("additional_header_fields")
    if additional_headers is not None:
        if not isinstance(additional_headers, dict):
            problems.append(
                f"{where}.additional_header_fields must be a dictionary"
            )
        else:
            for header_name, header_value in additional_headers.items():
                if not isinstance(header_value, list) or not all(
                    isinstance(item, str) for item in header_value
                ):
                    problems.append(
                        f"{where}.additional_header_fields[{header_name!r}] "
                        "must map to a list of strings"
                    )

    received_lines = email_message.get("received_lines")
    if received_lines is not None and (
        not isinstance(received_lines, list)
        or not all(isinstance(line, str) for line in received_lines)
    ):
        problems.append(f"{where}.received_lines must be a list of strings")


def _check_against_manifest(
    email_message: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
    entry: dict[str, Any],
    problems: list[str],
) -> None:
    """Verify role/order/content correspondence against the local materials."""
    expected = entry["expected"]
    where = f"manifest correspondence ({entry['file']})"

    def fail(message: str) -> None:
        problems.append(f"{where}: {message}")

    def target(ref: Any) -> dict[str, Any] | None:
        return by_id.get(ref) if isinstance(ref, str) else None

    def parse_timestamp(value: Any) -> datetime | None:
        if not isinstance(value, str):
            return None
        # Accept both "...:55Z" and "...:55.000Z" canonical forms; the
        # contract is the instant, not a particular fractional formatting.
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    for document_key, expected_key in (
        ("subject", "subject"),
        ("message_id", "message_id"),
        ("content_type", "content_type_header"),
    ):
        if email_message.get(document_key) != expected[expected_key]:
            fail(
                f"{document_key}={email_message.get(document_key)!r} does not "
                f"match expected {expected[expected_key]!r}"
            )

    document_date = parse_timestamp(email_message.get("date"))
    expected_date = parse_timestamp(expected["date_stix"])
    if document_date != expected_date:
        fail(
            f"date={email_message.get('date')!r} does not match expected "
            f"{expected['date_stix']!r} (instant mismatch)"
        )

    def check_address(ref: Any, spec: dict[str, Any], label: str) -> None:
        address = target(ref)
        if address is None:
            fail(f"{label} reference {ref!r} does not resolve")
            return
        if address.get("value") != spec["address"]:
            fail(
                f"{label} value {address.get('value')!r} != "
                f"{spec['address']!r} from the local material"
            )
        if spec.get("display_name") and address.get("display_name") != spec["display_name"]:
            fail(
                f"{label} display_name {address.get('display_name')!r} != "
                f"{spec['display_name']!r}"
            )

    check_address(email_message.get("from_ref"), expected["from"], "from_ref")

    if expected.get("sender"):
        check_address(email_message.get("sender_ref"), expected["sender"], "sender_ref")
    elif "sender_ref" in email_message:
        fail("sender_ref is present although the fixture has no Sender header")

    for property_name, spec_key in (("to_refs", "to"), ("cc_refs", "cc")):
        references = email_message.get(property_name) or []
        specs = expected.get(spec_key, [])
        actual_values = [
            (target(ref) or {}).get("value") for ref in references
        ]
        expected_values = [spec["address"] for spec in specs]
        if actual_values != expected_values:
            fail(
                f"{property_name} values/order {actual_values!r} != "
                f"header values {expected_values!r}"
            )
        for index, (ref, spec) in enumerate(zip(references, specs)):
            check_address(ref, spec, f"{property_name}[{index}]")

    if email_message.get("received_lines") != expected["received_lines"]:
        fail("received_lines do not preserve the original order/content")

    if email_message.get("additional_header_fields") != expected["additional_header_fields"]:
        fail(
            "additional_header_fields do not match the decoded fixture headers "
            f"(got {email_message.get('additional_header_fields')!r})"
        )

    raw_artifact = target(email_message.get("raw_email_ref"))
    raw_bytes = (DATA_DIR / entry["file"]).read_bytes()
    if raw_artifact is None:
        fail("raw_email_ref does not resolve to an Artifact")
    else:
        if raw_artifact.get("hashes", {}).get("SHA-256") != entry["raw_sha256"]:
            fail("raw_email_ref Artifact SHA-256 does not match the .eml file")
        try:
            raw_payload = base64.b64decode(
                raw_artifact.get("payload_bin", ""), validate=True
            )
            if raw_payload != raw_bytes:
                fail("raw_email_ref payload_bin does not reproduce the .eml bytes")
        except (binascii.Error, ValueError):
            fail("raw_email_ref payload_bin is not valid base64")

    if expected["is_multipart"]:
        components = email_message.get("body_multipart") or []
        part_expectations = expected["parts"]
        if len(components) != len(part_expectations):
            fail(
                f"body_multipart contains {len(components)} components but the "
                f"material manifest expects {len(part_expectations)}"
            )

        for index, (component, part_expected) in enumerate(
            zip(components, part_expectations)
        ):
            part_where = f"part[{index}] {part_expected['representation']}"

            if component.get("content_type") != part_expected["content_type"]:
                fail(
                    f"{part_where}: content_type "
                    f"{component.get('content_type')!r} != "
                    f"{part_expected['content_type']!r}"
                )
            if component.get("content_disposition") != part_expected["content_disposition"]:
                fail(
                    f"{part_where}: content_disposition "
                    f"{component.get('content_disposition')!r} != "
                    f"{part_expected['content_disposition']!r}"
                )

            disposition = (component.get("content_disposition") or "").lower()
            role = part_expected["role"]
            if role == "attachment" and not disposition.startswith("attachment"):
                fail(
                    f"{part_where}: manifest role is attachment but "
                    f"content_disposition={disposition!r}"
                )
            if role == "body" and not disposition.startswith("inline"):
                fail(
                    f"{part_where}: manifest role is body but "
                    f"content_disposition={disposition!r} is not inline"
                )
            if role == "inline" and not disposition.startswith("inline"):
                fail(
                    f"{part_where}: manifest role is inline but "
                    f"content_disposition={disposition!r}"
                )

            if part_expected["stix_component"] == "body":
                source_text = (
                    DATA_DIR / part_expected["text_source"]
                ).read_bytes().decode("utf-8")
                if component.get("body") != source_text:
                    fail(
                        f"{part_where}: component 'body' does not preserve the "
                        f"content source {part_expected['text_source']}"
                    )
                if "body_raw_ref" in component:
                    fail(
                        f"{part_where}: text-source part must not carry "
                        "body_raw_ref"
                    )
            else:
                artifact = target(component.get("body_raw_ref"))
                source_bytes = (DATA_DIR / part_expected["source"]).read_bytes()
                if artifact is None:
                    fail(
                        f"{part_where}: body_raw_ref "
                        f"{component.get('body_raw_ref')!r} does not resolve"
                    )
                    continue
                if artifact.get("hashes", {}).get("SHA-256") != part_expected["sha256"]:
                    fail(
                        f"{part_where}: artifact SHA-256 does not match "
                        f"manifest {part_expected['sha256']}"
                    )
                if artifact.get("mime_type") != part_expected["artifact_mime_type"]:
                    fail(
                        f"{part_where}: artifact mime_type "
                        f"{artifact.get('mime_type')!r} != "
                        f"{part_expected['artifact_mime_type']!r}"
                    )
                try:
                    payload = base64.b64decode(
                        artifact.get("payload_bin", ""), validate=True
                    )
                except (binascii.Error, ValueError):
                    fail(f"{part_where}: artifact payload_bin is not valid base64")
                    continue
                if payload != source_bytes:
                    fail(
                        f"{part_where}: artifact payload does not reproduce the "
                        f"original source {part_expected['source']} bytes"
                    )
                if hashlib.sha256(payload).hexdigest() != part_expected["sha256"]:
                    fail(f"{part_where}: decoded payload hash disagrees with manifest")
    else:
        source_text = (DATA_DIR / expected["body_source"]).read_bytes().decode("utf-8")
        if email_message.get("body") != source_text:
            fail("message-level 'body' does not preserve the body source content")
        if "body_multipart" in email_message:
            fail("non-multipart material must not be represented with body_multipart")


def validate_email_bundle(
    document: dict[str, Any], entry: dict[str, Any] | None = None
) -> bool:
    """Validate a plain-JSON STIX Bundle against the email contract.

    Raises :class:`EmailContractError` listing every violation; returns
    ``True`` when the representation (and, when ``entry`` is given, its
    correspondence to the local material manifest) is contract-conformant.
    """
    if not isinstance(document, dict) or document.get("type") != "bundle":
        raise EmailContractError("document is not a STIX 2.1 Bundle")
    objects = document.get("objects")
    if not isinstance(objects, list):
        raise EmailContractError("Bundle 'objects' must be a list")

    by_id: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for obj in objects:
        if not isinstance(obj, dict):
            problems.append(f"Bundle object is not a JSON object: {obj!r}")
            continue
        object_id = obj.get("id")
        if not object_id:
            problems.append(f"object of type {obj.get('type')!r} has no id")
        elif object_id in by_id:
            problems.append(f"duplicate object id: {object_id}")
        else:
            by_id[object_id] = obj

    email_messages = [
        obj for obj in objects if isinstance(obj, dict) and obj.get("type") == "email-message"
    ]
    if not email_messages:
        problems.append("Bundle contains no email-message object")

    for email_message in email_messages:
        _check_email_message(email_message, by_id, problems)

    for obj in objects:
        if isinstance(obj, dict) and obj.get("type") == "artifact":
            _check_artifact_integrity(obj, problems)

    if entry is not None:
        for email_message in email_messages:
            _check_against_manifest(email_message, by_id, entry, problems)

    if problems:
        raise EmailContractError(
            f"STIX 2.1 email contract violations ({len(problems)}):\n  - "
            + "\n  - ".join(problems)
        )
    return True


# ---------------------------------------------------------------------------
# Material integrity tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry", MANIFEST["emails"], ids=[entry["file"] for entry in MANIFEST["emails"]]
)
def test_local_email_materials_are_self_consistent(entry: dict[str, Any]) -> None:
    """The shipped .eml files decode to exactly the manifest/original bytes."""
    parsed = parse_email_material(entry)
    assert hashlib.sha256(parsed.raw).hexdigest() == entry["raw_sha256"]

    expected = entry["expected"]
    if expected["is_multipart"]:
        part_expectations = expected["parts"]
        assert len(parsed.parts) == len(part_expectations)
        for part, part_expected in zip(parsed.parts, part_expectations):
            assert hashlib.sha256(part.payload).hexdigest() == part_expected["sha256"]
            assert part.content_type_header == part_expected["content_type"]
            assert (part.content_disposition_header or "") == (
                part_expected["content_disposition"]
            )
            source_key = "text_source" if part_expected.get("text_source") else "source"
            source_relative = part_expected.get(source_key)
            if source_relative is not None:
                assert (DATA_DIR / source_relative).read_bytes() == part.payload
    else:
        assert (
            hashlib.sha256(parsed.parts[0].payload).hexdigest()
            == expected["body_sha256"]
        )
        assert (DATA_DIR / expected["body_source"]).read_bytes() == parsed.parts[0].payload


def test_binary_evidence_originals_are_valid_and_cid_is_linked() -> None:
    """Binary fixtures are real PNG/PDF bytes and the HTML references the CID."""
    png = (DATA_DIR / "originals" / "case-784-signature.png").read_bytes()
    pdf = (DATA_DIR / "originals" / "case-784-invoice.pdf").read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    assert png[-8:] == b"IEND\xaeB`\x82"
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")

    parsed = parse_email_material(MULTIPART_ENTRY)
    html_part = parsed.parts[1]
    referenced_cids = set(re.findall(r"cid:([^\"')\s>]+)", html_part.text))
    embedded_cids = {
        part.content_id.strip("<>") for part in parsed.parts if part.content_id
    }
    assert referenced_cids == {"case784-signature@example-investigation.org"}
    assert referenced_cids <= embedded_cids


# ---------------------------------------------------------------------------
# Construction + Bundle re-read + association (happy path, both materials)
# ---------------------------------------------------------------------------


def test_multipart_bundle_construction_is_deterministic() -> None:
    built_first = build_email_bundle(MULTIPART_ENTRY, email_slot=0)
    built_second = build_email_bundle(MULTIPART_ENTRY, email_slot=0)

    assert isinstance(built_first.bundle, Bundle)
    assert built_first.email.type == "email-message"
    assert built_first.email.is_multipart is True
    assert len(built_first.email.body_multipart) == 5

    object_types = sorted(obj.type for obj in built_first.bundle.objects)
    # 5 mailboxes: from, sender, 1 To, 2 Cc.
    assert object_types.count("email-addr") == 5
    # 3 artifacts: raw .eml, PDF attachment, inline PNG.
    assert object_types.count("artifact") == 3

    # Fixed ids + fixture timestamps make two independent builds identical.
    assert built_first.bundle.serialize() == built_second.bundle.serialize()


@pytest.mark.parametrize(
    ("filename", "email_slot"),
    [("case-784-multipart.eml", 0), ("case-784-plain.eml", 1)],
    ids=["multipart", "non-multipart"],
)
def test_construction_bundle_reread_and_reference_association(
    filename: str, email_slot: int
) -> None:
    """Construct -> serialize -> plain-JSON contract check -> stix2 re-read."""
    entry = entry_for(filename)
    built = build_email_bundle(entry, email_slot=email_slot)

    serialized = built.bundle.serialize()
    document = json.loads(serialized)

    # Expectations come from the STIX 2.1 contract + local manifest, evaluated
    # against plain JSON without invoking the library's validator.
    assert validate_email_bundle(document, entry) is True

    # The library re-read path must reproduce a Bundle with the same objects.
    reparsed = stix2.parse(serialized, version="2.1")
    assert isinstance(reparsed, Bundle)
    reparsed_emails = [obj for obj in reparsed.objects if obj.type == "email-message"]
    assert len(reparsed_emails) == 1
    email_message = reparsed_emails[0]
    by_id = {obj.id: obj for obj in reparsed.objects}

    # Every reference on the re-read message resolves to a typed object.
    assert isinstance(by_id[email_message.from_ref], EmailAddress)
    if email_message.get("sender_ref"):
        assert isinstance(by_id[email_message.sender_ref], EmailAddress)
    for reference in email_message.get("to_refs", []):
        assert isinstance(by_id[reference], EmailAddress)
    for reference in email_message.get("cc_refs", []):
        assert isinstance(by_id[reference], EmailAddress)
    assert isinstance(by_id[email_message.raw_email_ref], Artifact)

    if email_message.is_multipart:
        assert len(email_message.body_multipart) == len(entry["expected"]["parts"])
        for component in email_message.body_multipart:
            assert isinstance(component, EmailMIMEComponent)
            if component.get("body_raw_ref"):
                assert isinstance(by_id[component.body_raw_ref], Artifact)

    # Re-serializing the re-read Bundle is semantically identical.
    assert json.loads(reparsed.serialize()) == document


def test_body_organization_and_attachment_roles_survive_round_trip() -> None:
    """Explicit role-by-role assertions for the rich forensic material."""
    built = build_email_bundle(MULTIPART_ENTRY, email_slot=0)
    reparsed = stix2.parse(built.bundle.serialize(), version="2.1")
    email_message = next(
        obj for obj in reparsed.objects if obj.type == "email-message"
    )
    by_id = {obj.id: obj for obj in reparsed.objects}
    components = email_message.body_multipart

    plain_source = (DATA_DIR / "originals" / "case-784-body-plain.txt").read_bytes().decode()
    html_source = (DATA_DIR / "originals" / "case-784-body-html.html").read_bytes().decode()
    note_source = (DATA_DIR / "originals" / "case-784-note.txt").read_bytes().decode()
    pdf_source = (DATA_DIR / "originals" / "case-784-invoice.pdf").read_bytes()
    png_source = (DATA_DIR / "originals" / "case-784-signature.png").read_bytes()
    eml_source = (DATA_DIR / "case-784-multipart.eml").read_bytes()

    # Part 0/1: the multipart/alternative body renderings stay inline body
    # components with their exact decoded content.
    assert components[0].content_type == 'text/plain; charset="utf-8"'
    assert components[0].content_disposition == "inline"
    assert components[0].body == plain_source
    assert "CASE-784 BODY PLAIN MARKER" in components[0].body
    assert "body_raw_ref" not in components[0]

    assert components[1].content_type == 'text/html; charset="utf-8"'
    assert components[1].content_disposition == "inline"
    assert components[1].body == html_source
    assert "CASE-784 BODY HTML MARKER" in components[1].body
    assert "cid:case784-signature@example-investigation.org" in components[1].body

    # Part 2: a text attachment keeps its bytes in ``body`` (textual mapping)
    # while its attachment role is preserved via Content-Disposition.
    assert components[2].content_disposition == (
        'attachment; filename="case-784-note.txt"'
    )
    assert components[2].content_type.startswith("text/plain")
    assert components[2].body == note_source
    assert "CASE-784 ATTACHMENT NOTE MARKER" in components[2].body
    assert "body_raw_ref" not in components[2]

    # Part 3: binary PDF attachment -> Artifact reference with exact bytes.
    pdf_artifact = by_id[components[3].body_raw_ref]
    assert isinstance(pdf_artifact, Artifact)
    assert components[3].content_disposition == (
        'attachment; filename="case-784-invoice.pdf"'
    )
    assert pdf_artifact.mime_type == "application/pdf"
    assert base64.b64decode(pdf_artifact.payload_bin) == pdf_source
    assert pdf_artifact.hashes["SHA-256"] == hashlib.sha256(pdf_source).hexdigest()

    # Part 4: inline PNG evidence -> Artifact, but must NOT be relabeled as
    # an attachment and must preserve the original image bytes.
    png_artifact = by_id[components[4].body_raw_ref]
    assert isinstance(png_artifact, Artifact)
    assert components[4].content_disposition.startswith("inline")
    assert "case-784-signature.png" in components[4].content_disposition
    assert png_artifact.mime_type == "image/png"
    assert base64.b64decode(png_artifact.payload_bin) == png_source
    assert png_artifact.hashes["SHA-256"] == hashlib.sha256(png_source).hexdigest()

    # The raw .eml evidence Artifact reproduces the complete material bytes.
    raw_artifact = by_id[email_message.raw_email_ref]
    assert base64.b64decode(raw_artifact.payload_bin) == eml_source
    assert raw_artifact.hashes["SHA-256"] == MULTIPART_ENTRY["raw_sha256"]

    # Header-level reference association after Bundle re-read.
    assert by_id[email_message.from_ref].value == "forensics@example-investigation.org"
    assert by_id[email_message.from_ref].display_name == "Case 784 Forensics"
    assert by_id[email_message.sender_ref].value == "forensics-bot@example-investigation.org"
    assert [by_id[ref].value for ref in email_message.to_refs] == [
        "custodian@example-client.com"
    ]
    assert [by_id[ref].value for ref in email_message.cc_refs] == [
        "legal@example-investigation.org",
        "investigator@example-client.com",
    ]
    assert email_message.subject == "Case 784 evidence handoff - invoice chain"
    assert email_message.message_id == (
        "<case784-handoff-20261204@example-investigation.org>"
    )
    assert email_message.received_lines == MULTIPART_ENTRY["expected"]["received_lines"]
    assert email_message.additional_header_fields["X-Forensic-Label"] == [
        "证据材料 Case 784"
    ]
    assert email_message.date.year == 2026
    assert email_message.date.month == 12
    assert email_message.date.day == 4
    assert email_message.date.hour == 9
    assert email_message.date.minute == 11
    assert email_message.date.second == 55


def test_plain_email_round_trip_keeps_single_body_and_no_multipart_parts() -> None:
    built = build_email_bundle(PLAIN_ENTRY, email_slot=1)
    document = serialized_bundle_doc(built)
    validate_email_bundle(document, PLAIN_ENTRY)

    reparsed = stix2.parse(built.bundle.serialize(), version="2.1")
    email_message = next(
        obj for obj in reparsed.objects if obj.type == "email-message"
    )
    assert email_message.is_multipart is False
    assert "body_multipart" not in email_message
    assert email_message.body == (
        DATA_DIR / "originals" / "case-784-plain-body.txt"
    ).read_bytes().decode("utf-8")
    assert "CASE-784 PLAIN EMAIL BODY MARKER" in email_message.body
    assert email_message.subject == (
        "Case 784 plain notification (single text part)"
    )
    by_id = {obj.id: obj for obj in reparsed.objects}
    assert by_id[email_message.from_ref].value == "notifier@example-investigation.org"
    assert [by_id[ref].value for ref in email_message.to_refs] == [
        "custodian@example-client.com"
    ]
    assert isinstance(by_id[email_message.raw_email_ref], Artifact)


# ---------------------------------------------------------------------------
# Contract violations rejected by the library itself (construction + parse)
# ---------------------------------------------------------------------------

VALID_UUID = "00000000-0000-4000-8000-000000000001"


@pytest.mark.parametrize(
    ("factory", "expected_error", "match"),
    [
        (
            lambda: EmailMessage(
                is_multipart=False,
                body_multipart=[EmailMIMEComponent(body="stray parts")],
            ),
            DependentPropertiesError,
            "body_multipart",
        ),
        (
            lambda: EmailMessage(is_multipart=True, body="stray message body"),
            DependentPropertiesError,
            r"is_multipart, body\)",
        ),
        (
            lambda: EmailMIMEComponent(),
            AtLeastOnePropertyError,
            "body, body_raw_ref",
        ),
        (
            lambda: EmailMessage(
                is_multipart=False,
                body="x",
                from_ref=f"artifact--{VALID_UUID}",
            ),
            InvalidValueError,
            "from_ref",
        ),
        (
            lambda: EmailMIMEComponent(body_raw_ref=f"email-addr--{VALID_UUID}"),
            InvalidValueError,
            "body_raw_ref",
        ),
        (
            lambda: EmailMessage(
                is_multipart=False,
                body="x",
                from_ref="email-addr--not-a-valid-uuid",
            ),
            InvalidValueError,
            "valid STIX identifier",
        ),
    ],
    ids=[
        "non-multipart-with-body_multipart",
        "multipart-with-message-body",
        "mime-component-without-content",
        "from_ref-wrong-target-type",
        "body_raw_ref-wrong-target-type",
        "malformed-reference-identifier",
    ],
)
def test_library_construction_rejects_email_contract_violations(
    factory: Callable[[], Any], expected_error: type[Exception], match: str
) -> None:
    with pytest.raises(expected_error, match=match):
        factory()


CONFLICTING_EMAIL_JSON_CASES = [
    pytest.param(
        """
        {
          "type": "email-message",
          "spec_version": "2.1",
          "id": "email-message--78400000-0000-4000-8000-000000000101",
          "is_multipart": false,
          "body_multipart": [{"body": "conflicting parts"}]
        }
        """,
        DependentPropertiesError,
        "body_multipart",
        id="parse-non-multipart-with-parts",
    ),
    pytest.param(
        """
        {
          "type": "email-message",
          "spec_version": "2.1",
          "id": "email-message--78400000-0000-4000-8000-000000000102",
          "is_multipart": true,
          "body": "conflicting message body"
        }
        """,
        DependentPropertiesError,
        r"is_multipart, body\)",
        id="parse-multipart-with-body",
    ),
    pytest.param(
        """
        {
          "type": "email-message",
          "spec_version": "2.1",
          "id": "email-message--78400000-0000-4000-8000-000000000103",
          "is_multipart": true,
          "body_multipart": [
            {
              "content_type": "image/png",
              "content_disposition": "attachment; filename=\\"missing.png\\""
            }
          ]
        }
        """,
        InvalidValueError,
        "At least one of the",
        id="parse-mime-component-without-body-or-ref",
    ),
    pytest.param(
        """
        {
          "type": "email-message",
          "spec_version": "2.1",
          "id": "email-message--78400000-0000-4000-8000-000000000104",
          "is_multipart": false,
          "body": "x",
          "from_ref": "artifact--00000000-0000-4000-8000-000000000001"
        }
        """,
        InvalidValueError,
        "from_ref",
        id="parse-reference-wrong-type-prefix",
    ),
]


@pytest.mark.parametrize(
    ("json_text", "expected_error", "match"), CONFLICTING_EMAIL_JSON_CASES
)
def test_bundle_reread_rejects_conflicting_email_json(
    json_text: str, expected_error: type[Exception], match: str
) -> None:
    # The decode/re-encapsulate entry point must enforce the same contract
    # as construction: structurally parseable JSON is not enough.
    with pytest.raises(expected_error, match=match):
        stix2.parse(json_text, version="2.1")


# ---------------------------------------------------------------------------
# Semantic conflicts that structure-only parsing accepts: the independent
# contract oracle must reject them (role swaps, dangling/cross-wired refs,
# evidence mismatch, manifest correspondence breakage).
# ---------------------------------------------------------------------------


def _valid_multipart_document() -> dict[str, Any]:
    built = build_email_bundle(MULTIPART_ENTRY, email_slot=0)
    return json.loads(built.bundle.serialize())


def _email_object(document: dict[str, Any]) -> dict[str, Any]:
    return next(
        obj for obj in document["objects"] if obj.get("type") == "email-message"
    )


def _artifact_by_mime(document: dict[str, Any], mime_type: str) -> dict[str, Any]:
    return next(
        obj
        for obj in document["objects"]
        if obj.get("type") == "artifact" and obj.get("mime_type") == mime_type
    )


def mutate_flip_multipart_flag(document: dict[str, Any]) -> None:
    _email_object(document)["is_multipart"] = False


def mutate_add_message_body(document: dict[str, Any]) -> None:
    _email_object(document)["body"] = "conflicting message-level body"


def mutate_text_body_cross_wired_to_pdf_ref(document: dict[str, Any]) -> None:
    email_message = _email_object(document)
    pdf_artifact = _artifact_by_mime(document, "application/pdf")
    body_component = email_message["body_multipart"][0]
    body_component.pop("body")
    body_component["body_raw_ref"] = pdf_artifact["id"]


def mutate_binary_attachment_downgraded_to_body(document: dict[str, Any]) -> None:
    pdf_component = _email_object(document)["body_multipart"][3]
    pdf_component.pop("body_raw_ref")
    pdf_component["body"] = "%PDF-1.4 fake inline content with no evidence ref"


def mutate_dangling_component_reference(document: dict[str, Any]) -> None:
    _email_object(document)["body_multipart"][3]["body_raw_ref"] = (
        "artifact--00000000-0000-4000-8000-00000000dead"
    )


def mutate_from_reference_points_to_artifact(document: dict[str, Any]) -> None:
    email_message = _email_object(document)
    raw_artifact = next(
        obj
        for obj in document["objects"]
        if obj["id"] == email_message["raw_email_ref"]
    )
    email_message["from_ref"] = raw_artifact["id"]


def mutate_dangling_raw_email_reference(document: dict[str, Any]) -> None:
    _email_object(document)["raw_email_ref"] = (
        "artifact--00000000-0000-4000-8000-00000000beef"
    )


def mutate_artifact_hash_tampered(document: dict[str, Any]) -> None:
    _artifact_by_mime(document, "application/pdf")["hashes"]["SHA-256"] = (
        "0" * 64
    )


def mutate_artifact_payload_tampered(document: dict[str, Any]) -> None:
    pdf_artifact = _artifact_by_mime(document, "application/pdf")
    pdf_artifact["payload_bin"] = base64.b64encode(b"tampered evidence bytes").decode()


def mutate_header_value_not_list(document: dict[str, Any]) -> None:
    _email_object(document)["additional_header_fields"]["X-Case-Id"] = "784"


def mutate_swap_body_and_text_attachment_contents(document: dict[str, Any]) -> None:
    components = _email_object(document)["body_multipart"]
    components[0]["body"], components[2]["body"] = (
        components[2]["body"],
        components[0]["body"],
    )


def mutate_drop_evidence_component(document: dict[str, Any]) -> None:
    _email_object(document)["body_multipart"].pop()


def mutate_relabel_pdf_attachment_as_inline(document: dict[str, Any]) -> None:
    _email_object(document)["body_multipart"][3]["content_disposition"] = "inline"


CONTRACT_CONFLICT_CASES = [
    pytest.param(
        mutate_flip_multipart_flag,
        "body_multipart",
        False,
        id="flip-is_multipart-false-keeps-parts",
    ),
    pytest.param(
        mutate_add_message_body,
        r"is_multipart=true but 'body' is present",
        False,
        id="multipart-true-adds-message-body",
    ),
    pytest.param(
        mutate_text_body_cross_wired_to_pdf_ref,
        "textual component",
        False,
        id="text-body-cross-wired-to-binary-artifact",
    ),
    pytest.param(
        mutate_binary_attachment_downgraded_to_body,
        "non-textual component",
        False,
        id="binary-attachment-downgraded-to-inline-body",
    ),
    pytest.param(
        mutate_dangling_component_reference,
        "does not resolve",
        False,
        id="dangling-component-body_raw_ref",
    ),
    pytest.param(
        mutate_from_reference_points_to_artifact,
        "from_ref",
        False,
        id="from_ref-points-to-artifact",
    ),
    pytest.param(
        mutate_dangling_raw_email_reference,
        "does not resolve",
        False,
        id="dangling-raw_email_ref",
    ),
    pytest.param(
        mutate_artifact_hash_tampered,
        "SHA-256 does not match",
        False,
        id="artifact-hash-tampered",
    ),
    pytest.param(
        mutate_artifact_payload_tampered,
        "SHA-256 does not match",
        False,
        id="artifact-payload-tampered",
    ),
    pytest.param(
        mutate_header_value_not_list,
        "list of strings",
        False,
        id="additional-header-value-not-list",
    ),
    pytest.param(
        mutate_swap_body_and_text_attachment_contents,
        "case-784-body-plain.txt",
        True,
        id="swap-body-and-text-attachment-content",
    ),
    pytest.param(
        mutate_drop_evidence_component,
        "manifest expects 5",
        True,
        id="drop-inline-png-component",
    ),
    pytest.param(
        mutate_relabel_pdf_attachment_as_inline,
        "content_disposition",
        True,
        id="relabel-attachment-disposition-as-inline",
    ),
]


@pytest.mark.parametrize(
    ("mutate", "expected_fragment", "use_manifest"), CONTRACT_CONFLICT_CASES
)
def test_contract_oracle_rejects_conflicting_email_combinations(
    mutate: Callable[[dict[str, Any]], None],
    expected_fragment: str,
    use_manifest: bool,
) -> None:
    # Start from a fresh, known-good re-encapsulated representation and apply
    # one contract-breaking mutation. The document still parses as JSON (and
    # often as STIX), but the spec-derived oracle must reject it.
    document = copy.deepcopy(_valid_multipart_document())
    mutate(document)
    entry = MULTIPART_ENTRY if use_manifest else None
    with pytest.raises(EmailContractError, match=expected_fragment):
        validate_email_bundle(document, entry)


def test_contract_oracle_accepts_both_shipped_fixture_bundles() -> None:
    for entry, slot in ((MULTIPART_ENTRY, 0), (PLAIN_ENTRY, 1)):
        built = build_email_bundle(entry, email_slot=slot)
        document = json.loads(built.bundle.serialize())
        assert validate_email_bundle(document, entry) is True
