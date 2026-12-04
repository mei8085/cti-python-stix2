"""Offline evidence view for STIX 2 Sightings.

A :class:`~stix2.v21.Sighting` is an analyst's *report* that an intelligence
object was seen.  When a reviewer re-checks such a report, three different
things must be kept strictly separate:

1. **The report itself** -- who filed it (``created_by_ref``), what sources
   it cites (``external_references``), and its own time window
   (``first_seen``/``last_seen``).
2. **The report's aggregate claim** -- ``Sighting.count`` (and the
   ``summary`` flag).  This is a claimed total of occurrences.  It is never a
   list of individual observations and it must not be expanded into one
   evidence record per claimed occurrence.
3. **The observation materials actually attached** -- the objects referenced
   by ``observed_data_refs`` (STIX ``observed-data`` instances), together with
   the sighted intelligence object (``sighting_of_ref``) and the places or
   organizations where the sighting was reported
   (``where_sighted_refs``).  Each material keeps its own time range
   (``first_observed``/``last_observed`` for observed-data,
   ``valid_from``/``valid_until`` for indicators, ...) and its own source.

:func:`build_sighting_evidence_view` projects these pieces into a single,
JSON-serializable :class:`SightingEvidenceView`.  The view is a *read-only
projection*:

* it never adds, modifies, versions or revokes anything in the resolver's
  store and never mutates the Sighting or any resolved object;
* references that cannot be resolved from the offline source are represented
  explicitly with ``status="missing"`` and drive an explicit
  ``evidence_status`` of ``"partial"`` or ``"insufficient"`` -- material is
  never dropped silently and never fabricated;
* the reported ``count`` is carried through verbatim
  (``reported_count``/``report.claimed_count``) and its meaning (a report
  claim of aggregate occurrences) never changes depending on how many
  references resolve;
* every node carries the originating report's id (``report_id``), so the whole
  view is traceable back to the original Sighting.

The resolver accepts, offline and with no network access:

* a :class:`stix2.MemoryStore`, :class:`stix2.DataStore` or any object with a
  ``get(stix_id)`` method (a ``DataSource`` works too);
* a STIX ``Bundle`` (object or plain mapping) or a list/iterable of STIX
  objects / mappings;
* a plain ``{id: object}`` mapping;
* a callable ``resolve(ref_id) -> object | None``;
* ``None`` -- in which case every reference is reported as missing and the
  view explicitly states that evidence is insufficient.

Examples:
    >>> import stix2
    >>> from stix2.sighting_evidence import build_sighting_evidence_view
    >>> store = stix2.MemoryStore([sighting, indicator, observed_data, ...])
    >>> view = build_sighting_evidence_view(sighting, store)
    >>> view["evidence_status"]
    'sufficient'
    >>> view["reported_count"] == sighting["count"]
    True
    >>> import json; json.dumps(view.to_dict())  # fully JSON serializable
"""

from collections.abc import Mapping
import datetime as _datetime
import json as _json

from .base import _STIXBase
from .exceptions import STIXError
from .utils import format_datetime

__all__ = [
    "SightingEvidenceView",
    "SightingEvidence",
    "EvidenceView",
    "SightingEvidenceReport",
    "EvidenceReport",
    "EvidenceNode",
    "ObjectResolver",
    "build_sighting_evidence_view",
    "build_view",
    "sighting_evidence_view",
    "get_sighting_evidence_view",
    "get_sighting_evidence",
    "view_sighting_evidence",
    "analyze_sighting_evidence",
    "create_sighting_evidence_view",
    "generate_sighting_evidence_view",
    "build_evidence_view",
    "build_view_for_sighting_id",
    "coerce_resolver",
    "to_jsonable",
    # Status / verdict constants
    "STATUS_RESOLVED",
    "STATUS_MISSING",
    "EVIDENCE_SUFFICIENT",
    "EVIDENCE_PARTIAL",
    "EVIDENCE_INSUFFICIENT",
    "REASON_NO_OBSERVED_DATA_REFS",
    "REASON_ALL_MATERIALS_MISSING",
    "REASON_SOME_MATERIALS_MISSING",
    "REASON_ALL_MATERIALS_RESOLVED",
]

#: View format identifier.
VIEW_TYPE = "sighting-evidence-view"
SCHEMA_VERSION = "1.0"

#: Per-reference resolution status.
STATUS_RESOLVED = "resolved"
STATUS_MISSING = "missing"

#: Overall evidence adequacy verdict.
EVIDENCE_SUFFICIENT = "sufficient"
EVIDENCE_PARTIAL = "partial"
EVIDENCE_INSUFFICIENT = "insufficient"

#: Machine-readable reasons behind the verdict.
REASON_NO_OBSERVED_DATA_REFS = "no_observed_data_refs"
REASON_ALL_MATERIALS_MISSING = "all_observation_materials_missing"
REASON_SOME_MATERIALS_MISSING = "some_observation_materials_missing"
REASON_ALL_MATERIALS_RESOLVED = "all_observation_materials_resolved"

#: Role labels used on evidence nodes.
ROLE_SIGHTED_OBJECT = "sighted_object"
ROLE_WHERE_SIGHTED = "where_sighted"
ROLE_OBSERVATION_MATERIAL = "observation_material"

#: Human-readable verdicts (kept alongside the stable string constants).
VERDICT_LABELS = {
    EVIDENCE_SUFFICIENT: "证据充分：报告附带的全部观测材料均可离线核验。",
    EVIDENCE_PARTIAL: "证据部分缺失：部分观测材料无法从离线来源解析。",
    EVIDENCE_INSUFFICIENT: "证据不足：报告未附带可核验的观测材料，或材料全部缺失。",
}


# ---------------------------------------------------------------------------
# Small normalization helpers
# ---------------------------------------------------------------------------

def _mapping_get(obj, key, default=None):
    """``obj.get(key)`` that also works for objects exposing mapping access."""
    if obj is None:
        return default
    try:
        return obj.get(key, default)
    except AttributeError:
        return default


def _is_mapping(obj):
    return isinstance(obj, Mapping)


def _to_iso(value):
    """Convert a STIX timestamp value to a canonical UTC ISO string."""
    if value is None:
        return None
    if isinstance(value, _datetime.datetime):
        return format_datetime(value)
    if isinstance(value, _datetime.date):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return str(value)


def to_jsonable(value):
    """Recursively convert STIX objects/datetimes into plain JSON-native data.

    The conversion is a projection: it never mutates the source objects.
    """
    if isinstance(value, _STIXBase):
        value = dict(value)
    if isinstance(value, Mapping):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, _datetime.datetime):
        return _to_iso(value)
    if isinstance(value, _datetime.date):
        return value.isoformat()
    return value


# Public alias for callers that want the plain projection directly.
jsonable = to_jsonable


def _modified_sort_key(obj):
    modified = _mapping_get(obj, "modified")
    return _to_iso(modified) or ""


def _index_objects(objects):
    """Index an iterable of STIX objects/mappings by ``id``.

    When several versions of the same id are present, the one with the latest
    ``modified`` timestamp wins (mirroring ``MemoryStore`` semantics).
    """
    index = {}
    for obj in objects or []:
        if isinstance(obj, _STIXBase):
            obj_id = obj.get("id")
        elif _is_mapping(obj):
            obj_id = obj.get("id")
        else:
            continue
        if not obj_id:
            continue
        existing = index.get(obj_id)
        if existing is None or _modified_sort_key(obj) >= _modified_sort_key(existing):
            index[obj_id] = obj
    return index


def _null_resolver(ref_id):  # noqa: ARG001 - uniform resolver signature
    return None


class ObjectResolver(object):
    """Read-only offline lookup of STIX objects by id.

    Instances are callable: ``resolver("indicator--...")`` returns the object
    or ``None`` when it is not available offline.
    """

    def __init__(self, lookup=None, kind="callable"):
        if lookup is None:
            lookup = _null_resolver
        elif not callable(lookup):
            if hasattr(lookup, "get"):
                lookup_obj = lookup

                def lookup(ref_id):
                    return _safe_get(lookup_obj, ref_id)
            elif _is_mapping(lookup):
                index = lookup

                def lookup(ref_id):
                    return index.get(ref_id)
            else:
                raise TypeError(
                    "ObjectResolver lookup must be callable, a mapping, or an "
                    "object with a get(stix_id) method."
                )
        self._lookup = lookup
        self.kind = kind

    @classmethod
    def from_source(cls, source):
        """Build a resolver from any supported offline source.

        See :func:`coerce_resolver` for the accepted source forms.
        """
        resolve, kind = coerce_resolver(source)
        resolver = cls(resolve, kind=kind)
        return resolver

    def resolve(self, ref_id):
        """Return the object for ``ref_id`` or ``None``."""
        if ref_id is None:
            return None
        return self._lookup(ref_id)

    def __call__(self, ref_id):
        return self.resolve(ref_id)


def _safe_get(source, ref_id):
    """Call ``source.get(ref_id)``, treating "not found" as ``None``.

    Stores differ in whether a missing id returns ``None`` or raises; the
    evidence view treats every resolution failure as missing material and
    records it explicitly rather than crashing the review.
    """
    try:
        return source.get(ref_id)
    except (KeyError, AttributeError, STIXError):
        return None
    except Exception:  # noqa: BLE001 - a broken offline source must not abort the view
        return None


def coerce_resolver(source=None, resolver=None):
    """Coerce a variety of offline sources into ``(resolve_fn, kind)``.

    Supported forms are described in the module docstring.  When neither
    ``source`` nor ``resolver`` is given, a resolver that always returns
    ``None`` is returned (the view then reports insufficient evidence).
    """
    if resolver is not None:
        if isinstance(resolver, ObjectResolver):
            return resolver, resolver.kind
        if callable(resolver):
            return resolver, "callable"
        if hasattr(resolver, "get"):
            return (lambda rid: _safe_get(resolver, rid)), "source-get"
        if _is_mapping(resolver):
            return (lambda rid: resolver.get(rid)), "mapping"
        raise TypeError("resolver must be callable, a mapping, or have a get() method")

    if source is None:
        return _null_resolver, "none"

    if isinstance(source, ObjectResolver):
        return source, source.kind

    if callable(source) and not _is_mapping(source):
        return source, "callable"

    # STIX Bundle (object or plain mapping) carrying its own objects list.
    if _is_mapping(source) and source.get("type") == "bundle":
        index = _index_objects(source.get("objects", []))
        return index.get, "bundle"

    # Plain {id: object} mapping (including a Mapping of parsed STIX objects).
    if _is_mapping(source):
        # A mapping that looks like a single STIX object but happens to have
        # an "id": treat it as a one-object source only when it is not an
        # id->object index.  Heuristic: values are STIX objects/mappings with
        # their own "id".
        values = list(source.values())
        looks_like_index = bool(values) and all(
            isinstance(v, (_STIXBase, Mapping)) and _mapping_get(v, "id")
            and _mapping_get(v, "id") == key
            for key, v in list(source.items())[:8]
        )
        if looks_like_index:
            return (lambda rid: source.get(rid)), "mapping"
        # Otherwise it may be a raw bundle-like mapping without type; index
        # any contained "objects" list if present.
        if isinstance(source.get("objects"), (list, tuple)):
            index = _index_objects(source.get("objects"))
            return index.get, "bundle"
        return (lambda rid: source.get(rid)), "mapping"

    if hasattr(source, "get"):
        # DataStore / DataStoreMixin / DataSource / FileSystemStore / ...
        kind = "datastore" if hasattr(source, "source") and hasattr(source, "query") else "source-get"
        return (lambda rid: _safe_get(source, rid)), kind

    if isinstance(source, (list, tuple, set, frozenset)) or hasattr(source, "__iter__"):
        index = _index_objects(source)
        return index.get, "iterable"

    raise TypeError(
        "Unsupported offline source type {0!r}; pass a STIX store, Bundle, "
        "list of objects, id->object mapping, or resolver callable.".format(
            type(source).__name__
        )
    )


# ---------------------------------------------------------------------------
# Time ranges and sources
# ---------------------------------------------------------------------------

#: Per-type interval fields used to preserve each material's own time range.
_TIME_RANGE_FIELDS = {
    "sighting": ("first_seen", "last_seen"),
    "observed-data": ("first_observed", "last_observed"),
    "indicator": ("valid_from", "valid_until"),
    "report": ("published", "modified"),
    "campaign": ("first_seen", "last_seen"),
    "threat-actor": ("first_seen", "last_seen"),
    "intrusion-set": ("first_seen", "last_seen"),
    "course-of-action": (None, None),
    "location": (None, None),
    "identity": (None, None),
}

_TIMESTAMP_FIELDS = ("created", "modified", "first_seen", "last_seen",
                     "first_observed", "last_observed", "valid_from",
                     "valid_until", "published")


def extract_time_range(obj):
    """Return ``{"start": ..., "end": ..., "basis": (field, field)}``.

    The interval fields are chosen by the object's STIX type so that each
    material keeps the time range the spec defines for it.  Objects without
    an observation interval (e.g. Location/Identity) yield ``None`` bounds;
    their ``created``/``modified`` timestamps are preserved separately.
    """
    obj_type = _mapping_get(obj, "type")
    start_field, end_field = _TIME_RANGE_FIELDS.get(obj_type, ("created", "modified"))
    start = _to_iso(_mapping_get(obj, start_field)) if start_field else None
    end = _to_iso(_mapping_get(obj, end_field)) if end_field else None
    return {
        "start": start,
        "end": end,
        "basis": [start_field, end_field],
    }


def extract_timestamps(obj):
    """Preserve every temporal property present on the object."""
    return {
        field: _to_iso(_mapping_get(obj, field))
        for field in _TIMESTAMP_FIELDS
        if _mapping_get(obj, field) is not None
    }


def compact_identity(obj):
    """Small traceable summary of a resolved creator/identity."""
    if obj is None:
        return None
    return {
        "id": _mapping_get(obj, "id"),
        "type": _mapping_get(obj, "type"),
        "name": _mapping_get(obj, "name"),
        "identity_class": _mapping_get(obj, "identity_class"),
    }


def extract_source(obj, resolve):
    """Extract provenance (creator ref + resolved creator + external refs).

    The creator identity is resolved through the same offline resolver; a
    missing creator is flagged rather than guessed.
    """
    created_by_ref = _mapping_get(obj, "created_by_ref")
    creator = None
    creator_status = STATUS_MISSING if created_by_ref else None
    if created_by_ref:
        creator_obj = resolve(created_by_ref)
        if creator_obj is not None:
            creator = compact_identity(creator_obj)
            creator_status = STATUS_RESOLVED
    external_refs = to_jsonable(_mapping_get(obj, "external_references") or [])
    return {
        "created_by_ref": created_by_ref,
        "creator": creator,
        "creator_status": creator_status,
        "external_references": external_refs,
    }


def object_label(obj, ref_id):
    """Best human-readable label for a resolved object."""
    if not _is_mapping(obj):
        return ref_id
    for field in ("name", "title", "summary", "description"):
        value = _mapping_get(obj, field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return _mapping_get(obj, "id") or ref_id


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------

class EvidenceNode(dict):
    """One traced link in the evidence view.

    Works both as a plain mapping (``node["ref"]``) and via attribute access
    (``node.ref``).  All values are JSON-native data.
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, name, value):
        # The view is a projection: keep attribute and item access consistent.
        self[name] = value

    def to_dict(self):
        return to_jsonable(dict(self))

    def to_json(self, indent=None, sort_keys=False):
        return _json.dumps(self.to_dict(), indent=indent, sort_keys=sort_keys,
                           ensure_ascii=False)

    def __repr__(self):
        return "EvidenceNode(role={0!r}, ref={1!r}, status={2!r})".format(
            self.get("role"), self.get("ref"), self.get("status"),
        )


def build_node(ref, role, link_field, report_id, resolve, *,
               include_object=True, include_contained=True):
    """Build one :class:`EvidenceNode` for a referenced object."""
    node = EvidenceNode()
    node["role"] = role
    node["link_field"] = link_field
    node["ref"] = ref
    node["id"] = ref
    node["report_id"] = report_id
    node["trace"] = {
        "report_id": report_id,
        "link_field": link_field,
        "role": role,
    }

    obj = resolve(ref) if ref is not None else None
    if obj is None:
        node["status"] = STATUS_MISSING
        node["resolved"] = False
        node["evidence_available"] = False
        node["type"] = None
        node["label"] = ref
        node["name"] = None
        node["object"] = None
        node["time_range"] = None
        node["timestamps"] = {}
        node["source"] = None
        node["warnings"] = [
            {
                "code": "referenced_object_missing",
                "message": "Reference {0!r} ({1}) cannot be resolved from the "
                           "offline source; evidence for this link is insufficient.".format(
                               ref, link_field,
                           ),
                "ref": ref,
                "report_id": report_id,
            }
        ]
        if role == ROLE_OBSERVATION_MATERIAL:
            node["observation"] = None
            node["contained_objects"] = []
            node["embedded_observables"] = []
        return node

    plain_obj = to_jsonable(obj)
    obj_type = _mapping_get(obj, "type")
    node["status"] = STATUS_RESOLVED
    node["resolved"] = True
    node["evidence_available"] = True
    node["type"] = obj_type
    node["label"] = object_label(obj, ref)
    node["name"] = node["label"]
    node["object"] = plain_obj if include_object else None
    node["time_range"] = extract_time_range(obj)
    node["timestamps"] = extract_timestamps(obj)
    node["source"] = extract_source(obj, resolve)
    node["warnings"] = []

    if role == ROLE_WHERE_SIGHTED:
        node["where_kind"] = (
            "organization" if obj_type == "identity"
            else "location" if obj_type == "location"
            else obj_type
        )

    if role == ROLE_OBSERVATION_MATERIAL:
        node["observation"] = {
            "first_observed": _to_iso(_mapping_get(obj, "first_observed")),
            "last_observed": _to_iso(_mapping_get(obj, "last_observed")),
            # Verbatim aggregate claim made by the observed-data material.
            "number_observed": _mapping_get(obj, "number_observed"),
        }
        node["contained_objects"] = _build_contained_object_refs(
            obj, resolve, report_id, include=include_contained,
        )
        node["embedded_observables"] = _build_embedded_observables(obj)
    else:
        node.setdefault("contained_objects", [])
        node.setdefault("embedded_observables", [])

    return node


def _build_contained_object_refs(observed_data, resolve, report_id, *, include=True):
    """Summarize the SCO/SRO references carried by an observed-data object."""
    refs = _mapping_get(observed_data, "object_refs") or []
    result = []
    for ref in refs:
        if not include:
            result.append({"ref": ref, "status": "not_inspected", "type": None})
            continue
        target = resolve(ref)
        if target is None:
            result.append({
                "ref": ref,
                "status": STATUS_MISSING,
                "type": None,
                "label": ref,
                "report_id": report_id,
            })
        else:
            result.append({
                "ref": ref,
                "status": STATUS_RESOLVED,
                "type": _mapping_get(target, "type"),
                "label": object_label(target, ref),
                "report_id": report_id,
            })
    return result


def _build_embedded_observables(observed_data):
    """Project the deprecated inline ``objects`` map of an observed-data."""
    objects = _mapping_get(observed_data, "objects")
    if not _is_mapping(objects):
        return []
    result = []
    for key, observable in objects.items():
        item = {"map_key": str(key)}
        if _is_mapping(observable):
            item["type"] = _mapping_get(observable, "type")
            item["id"] = _mapping_get(observable, "id")
            item["label"] = object_label(
                observable, _mapping_get(observable, "id") or str(key),
            )
            item["object"] = to_jsonable(observable)
        else:
            item["value"] = to_jsonable(observable)
        result.append(item)
    return result


# ---------------------------------------------------------------------------
# The view
# ---------------------------------------------------------------------------

class SightingEvidenceView(dict):
    """Read-only offline evidence projection for one Sighting report.

    Access the projection by key (``view["evidence_status"]``), by attribute
    (``view.evidence_status``), or convert it to plain JSON-safe data with
    :meth:`to_dict` / :meth:`to_json`.
    """

    def __init__(self, sighting, source=None, *, resolver=None,
                 include_objects=True, include_contained=True):
        super(SightingEvidenceView, self).__init__()
        resolve, source_kind = coerce_resolver(source, resolver)

        report = _coerce_sighting(sighting, resolve)
        if not _is_mapping(report):
            raise TypeError(
                "sighting must be a stix2 Sighting, a STIX mapping/dict, a "
                "JSON string, or a Sighting id resolvable through the source."
            )

        report_type = report.get("type")
        report_id = report.get("id")
        if not report_id:
            raise ValueError("Sighting report is missing its 'id'; cannot build a traceable view.")
        if report_type is not None and report_type != "sighting":
            raise ValueError(
                "Expected a 'sighting' object but got type {0!r} (id={1!r}).".format(
                    report_type, report_id,
                )
            )

        sighting_of_ref = report.get("sighting_of_ref")
        if not sighting_of_ref:
            raise ValueError(
                "Sighting {0!r} is missing required 'sighting_of_ref'; the "
                "evidence view cannot associate a reported intelligence object.".format(report_id)
            )

        claimed_count = report.get("count")  # verbatim, may be None / 0
        is_summary = bool(report.get("summary", False))

        warnings = []

        # --- Report section (traceable to the original report) -------------
        report_source = extract_source(report, resolve)
        report_time_range = extract_time_range(report)
        report_section = EvidenceNode()  # noqa:  reuse dict-style container
        report_section.update({
            "id": report_id,
            "type": "sighting",
            "spec_version": report.get("spec_version"),
            "summary": is_summary,
            # The report's own aggregate claim, preserved exactly.
            "claimed_count": claimed_count,
            "count": claimed_count,
            "description": report.get("description"),
            "labels": to_jsonable(report.get("labels") or []),
            "first_seen": _to_iso(report.get("first_seen")),
            "last_seen": _to_iso(report.get("last_seen")),
            "created": _to_iso(report.get("created")),
            "modified": _to_iso(report.get("modified")),
            "time_range": report_time_range,
            "timestamps": extract_timestamps(report),
            "created_by_ref": report.get("created_by_ref"),
            "source": report_source,
            "external_references": report_source["external_references"],
            # Full original report as a plain projection: the output stays
            # traceable even when no referenced material is available.
            "object": to_jsonable(report) if include_objects else None,
        })

        # --- The sighted intelligence object --------------------------------
        sighted_node = build_node(
            sighting_of_ref, ROLE_SIGHTED_OBJECT, "sighting_of_ref",
            report_id, resolve, include_object=include_objects,
            include_contained=include_contained,
        )
        warnings.extend(sighted_node.get("warnings", []))

        # --- Report places / organizations ----------------------------------
        where_refs = list(report.get("where_sighted_refs") or [])
        where_nodes = [
            build_node(
                ref, ROLE_WHERE_SIGHTED, "where_sighted_refs", report_id,
                resolve, include_object=include_objects,
            )
            for ref in where_refs
        ]
        for node in where_nodes:
            warnings.extend(node.get("warnings", []))

        location_nodes = [n for n in where_nodes if n.get("type") == "location"]
        organization_nodes = [n for n in where_nodes if n.get("type") == "identity"]
        # Missing/unknown where-refs are neither locations nor organizations
        # by type; keep them visible in ``where_sighted`` and ``missing_links``.

        # --- Actual observation materials ----------------------------------
        evidence_refs = list(report.get("observed_data_refs") or [])
        evidence_nodes = [
            build_node(
                ref, ROLE_OBSERVATION_MATERIAL, "observed_data_refs",
                report_id, resolve, include_object=include_objects,
                include_contained=include_contained,
            )
            for ref in evidence_refs
        ]
        for node in evidence_nodes:
            warnings.extend(node.get("warnings", []))

        resolved_evidence = [n for n in evidence_nodes if n["status"] == STATUS_RESOLVED]
        missing_evidence = [n for n in evidence_nodes if n["status"] == STATUS_MISSING]

        requested = len(evidence_refs)
        resolved_count = len(resolved_evidence)
        missing_count = len(missing_evidence)

        if requested == 0:
            status = EVIDENCE_INSUFFICIENT
            reasons = [REASON_NO_OBSERVED_DATA_REFS]
        elif missing_count == 0:
            status = EVIDENCE_SUFFICIENT
            reasons = [REASON_ALL_MATERIALS_RESOLVED]
        elif resolved_count == 0:
            status = EVIDENCE_INSUFFICIENT
            reasons = [REASON_ALL_MATERIALS_MISSING]
        else:
            status = EVIDENCE_PARTIAL
            reasons = [REASON_SOME_MATERIALS_MISSING]

        # Sum of the *materials' own* aggregate claims (ObservedData
        # number_observed).  This is distinct from the Sighting.count claim
        # and is never substituted for it.
        material_observation_total = 0
        for node in resolved_evidence:
            observation = node.get("observation") or {}
            number = observation.get("number_observed")
            if isinstance(number, int):
                material_observation_total += number

        evidence_summary = {
            "status": status,
            "verdict_label": VERDICT_LABELS[status],
            "evidence_sufficient": status == EVIDENCE_SUFFICIENT,
            "has_resolved_materials": resolved_count > 0,
            "requested_ref_count": requested,
            "resolved_count": resolved_count,
            "missing_count": missing_count,
            "resolved_refs": [n["ref"] for n in resolved_evidence],
            "missing_refs": [n["ref"] for n in missing_evidence],
            "reasons": reasons,
            "claimed_count": claimed_count,
            "material_observation_total": material_observation_total,
            "note": (
                "Sighting.count is the report's own aggregate claim and is "
                "preserved unchanged; evidence entries correspond one-to-one "
                "with observed_data_refs and are never expanded from count."
            ),
        }

        count_semantics = {
            "field": "count",
            "value": claimed_count,
            "meaning": "Aggregate number of occurrences the reporting party claims for this Sighting.",
            "basis": "original Sighting.count property",
            "is_aggregate_statement": True,
            "summary_flag": is_summary,
            "expanded_into_individual_observations": False,
            "changes_with_reference_resolution": False,
            "resolved_evidence_material_count": resolved_count,
            "resolved_material_observation_total": material_observation_total,
        }

        traceability = {
            "view_type": VIEW_TYPE,
            "schema_version": SCHEMA_VERSION,
            "report_id": report_id,
            "report_type": "sighting",
            "original_report_ref": report_id,
            "link_fields": [
                "sighting_of_ref", "where_sighted_refs", "observed_data_refs",
            ],
            "every_node_carries_report_id": True,
            "output_kind": "read-only-offline-projection",
            "source_backend": source_kind,
            "mutation_performed": False,
        }

        # --- Assemble the primary schema ------------------------------------
        self["view_type"] = VIEW_TYPE
        self["schema_version"] = SCHEMA_VERSION
        self["report_id"] = report_id
        self["sighting_id"] = report_id
        self["report"] = report_section

        # Top-level, verbatim quantity.  These aliases all point at the same
        # untouched report claim; resolution results never overwrite them.
        self["reported_count"] = claimed_count
        self["claimed_count"] = claimed_count
        self["count"] = claimed_count
        self["count_semantics"] = count_semantics

        self["sighted_object"] = sighted_node
        self["sighted"] = sighted_node
        self["intel_object"] = sighted_node
        self["sighting_of_ref"] = sighting_of_ref

        self["where_sighted"] = where_nodes
        self["where_sighted_refs"] = list(where_refs)
        self["locations"] = location_nodes
        self["organizations"] = organization_nodes

        # Primary evidence collection: exactly one node per attached ref.
        self["evidence"] = evidence_nodes
        self["observation_materials"] = evidence_nodes
        self["materials"] = evidence_nodes
        self["observed_data"] = evidence_nodes
        self["observed_data_refs"] = list(evidence_refs)

        self["evidence_summary"] = evidence_summary
        self["evidence_status"] = status
        self["evidence_sufficient"] = evidence_summary["evidence_sufficient"]
        # Boolean verdict aliases for callers that prefer predicates.
        self["has_sufficient_evidence"] = evidence_summary["evidence_sufficient"]
        self["evidence_complete"] = status == EVIDENCE_SUFFICIENT
        self["evidence_partial"] = status == EVIDENCE_PARTIAL
        self["insufficient_evidence"] = status == EVIDENCE_INSUFFICIENT
        self["missing_evidence"] = missing_evidence
        self["missing_links"] = [
            {"ref": w.get("ref"), "link_field": w.get("link_field"),
             "role": w.get("role"), "report_id": report_id}
            for w in (
                [sighted_node] + where_nodes + evidence_nodes
            ) if w.get("status") == STATUS_MISSING
        ]

        self["warnings"] = warnings
        self["findings"] = warnings
        self["traceability"] = traceability

    # -- convenient access -------------------------------------------------
    def to_dict(self):
        """Return a deep, plain JSON-native copy of the view."""
        return to_jsonable(dict(self))

    def to_json(self, indent=2, sort_keys=False, ensure_ascii=False):
        """Serialize the view to a JSON string."""
        return _json.dumps(
            self.to_dict(), indent=indent, sort_keys=sort_keys,
            ensure_ascii=ensure_ascii,
        )

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(
                "{0!r} object has no attribute {1!r}".format(
                    type(self).__name__, name,
                )
            ) from None

    def __setattr__(self, name, value):
        self[name] = value

    def __repr__(self):
        return (
            "SightingEvidenceView(report_id={0!r}, evidence_status={1!r}, "
            "reported_count={2!r}, evidence_materials={3})".format(
                self.get("report_id"), self.get("evidence_status"),
                self.get("reported_count"), len(self.get("evidence", [])),
            )
        )

    def __str__(self):
        return self.to_json()


# Semantic alias for callers that prefer an "Evidence" naming.
SightingEvidence = SightingEvidenceView
EvidenceView = SightingEvidenceView
# Report-oriented aliases.
SightingEvidenceReport = SightingEvidenceView
EvidenceReport = SightingEvidenceView


def _coerce_sighting(sighting, resolve):
    """Normalize the ``sighting`` argument to a mapping.

    Accepts STIX objects, mappings, JSON strings, and a Sighting id that the
    resolver can fetch.
    """
    if sighting is None:
        raise TypeError("sighting is required")
    if _is_mapping(sighting):
        return sighting
    if isinstance(sighting, str):
        text = sighting.strip()
        if text.startswith("{"):
            try:
                parsed = _json.loads(text)
            except ValueError as exc:
                raise ValueError("sighting JSON string could not be parsed: {0}".format(exc)) from exc
            if not _is_mapping(parsed):
                raise TypeError("sighting JSON must decode to a STIX object mapping.")
            return parsed
        if "--" in sighting:
            resolved = resolve(sighting)
            if resolved is None:
                raise KeyError(
                    "Sighting {0!r} could not be resolved from the offline source.".format(sighting)
                )
            return resolved
        raise TypeError(
            "sighting string must be a JSON STIX object or a Sighting id; got {0!r}.".format(sighting)
        )
    raise TypeError(
        "sighting must be a stix2 Sighting, a mapping, a JSON string, or an id; "
        "got {0!r}.".format(type(sighting).__name__)
    )


def build_sighting_evidence_view(sighting, source=None, *, resolver=None,
                                 include_objects=True, include_contained=True):
    """Build the offline evidence view for one Sighting report.

    Args:
        sighting: a :class:`stix2.v21.Sighting` / ``stix2.v20.Sighting`, a
            STIX mapping/dict, a JSON string, or a Sighting id resolvable via
            ``source``/``resolver``.
        source: optional offline source -- a STIX store/data source (object
            with ``get``), a Bundle, a list/iterable of STIX objects, or an
            ``{id: object}`` mapping.
        resolver: optional explicit callable ``(ref_id) -> object | None`` or
            object with ``get``.  Takes precedence over ``source``.
        include_objects: include the full resolved objects in the projection
            (default ``True``).  When ``False`` only references and statuses
            are included.
        include_contained: summarize ``observed-data.object_refs`` targets
            (default ``True``).

    Returns:
        SightingEvidenceView: a dict/attribute-accessible, JSON-serializable
        read-only projection.
    """
    return SightingEvidenceView(
        sighting, source, resolver=resolver,
        include_objects=include_objects, include_contained=include_contained,
    )


# Naming aliases matching common calling conventions.
build_view = build_sighting_evidence_view
sighting_evidence_view = build_sighting_evidence_view
get_sighting_evidence_view = build_sighting_evidence_view
get_sighting_evidence = build_sighting_evidence_view
view_sighting_evidence = build_sighting_evidence_view
analyze_sighting_evidence = build_sighting_evidence_view
create_sighting_evidence_view = build_sighting_evidence_view
generate_sighting_evidence_view = build_sighting_evidence_view
build_evidence_view = build_sighting_evidence_view


def build_view_for_sighting_id(sighting_id, source=None, *, resolver=None, **kwargs):
    """Resolve a Sighting by id from an offline source and build its view.

    Raises ``KeyError`` if the Sighting itself is not available.
    """
    resolve, _kind = coerce_resolver(source, resolver)
    sighting = resolve(sighting_id)
    if sighting is None:
        raise KeyError(
            "Sighting {0!r} was not found in the offline source.".format(sighting_id)
        )
    return build_sighting_evidence_view(sighting, resolver=resolve, **kwargs)
