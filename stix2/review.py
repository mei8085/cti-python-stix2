"""Read-only correlation and aggregation of STIX opinions and notes.

The "review view" brings together the two kinds of analyst review evidence
that cite threat-intelligence objects through ``object_refs``:

* ``opinion`` objects carry an endorsement level (the STIX ``opinion``
  vocabulary: ``strongly-disagree`` ... ``strongly-agree``) and an optional
  ``explanation``.  Every preserved *version* of an opinion is endorsement
  evidence, so a later attitude change never erases an earlier entry.
* ``note`` objects carry side notes (``content``, optional ``abstract`` and
  free-text ``authors``).  Notes are commentary, not votes: they are kept in
  their own collection and never feed an opinion tally.

The aggregation is organized **by the referenced intelligence object**.  For
each referenced id it exposes the resolved object (when present in the
corpus), the full version history of that object, the chronological opinion
records with level/explanation and author attribution, the chronological
note records with their content and source, and the review materials
(``report``/``grouping`` objects or explicitly supplied materials) that also
contain the object.

Objects that share one review material can all trace back to that material
through :attr:`ReviewedObject.materials` / :attr:`ReviewMaterial.members`.
References that cannot be resolved against the supplied corpus are reported
separately in :attr:`ReviewView.unresolved`.

The view is deliberately evidence-only: it reports raw per-level counts but
never derives a consensus, majority, score or stance.  All inputs are only
read; the returned objects are new result structures and the original STIX
objects/dicts are never modified.

Main entry points:

* :func:`build_review_view` -- build a :class:`ReviewView` from any supported
  input (STIX objects, dicts, bundles, lists, data sources/stores).
* :class:`ReviewAggregator` -- incremental builder for larger corpora.

Example::

    import stix2
    from stix2.review import build_review_view

    view = build_review_view([identity, threat_actor, opinion_v1, opinion_v2,
                              note, report])
    target = view["threat-actor--..."]
    for op in target.opinions:
        print(op.modified, op.created_by_ref, op.opinion, op.explanation)
    for note in target.notes:
        print(note.modified, note.created_by_ref, note.content)
    print(view.unresolved)
"""

from __future__ import annotations

import collections.abc
import datetime as dt
import json

from stix2.utils import parse_into_datetime

#: Canonical STIX 2 opinion levels, ordered from strongest rejection to
#: strongest endorsement.  The order is used only for deterministic
#: presentation/tally ordering; it is not a scoring scale and the
#: aggregation never maps levels to a numeric verdict.
OPINION_LEVELS = (
    "strongly-disagree",
    "disagree",
    "neutral",
    "agree",
    "strongly-agree",
)

#: Default STIX object types that act as shared review materials.  A
#: ``report`` cites a set of intelligence objects as published material; a
#: ``grouping`` collects related objects.  Custom material types can be
#: supplied explicitly through the ``materials`` argument or
#: ``material_types``.
DEFAULT_MATERIAL_TYPES = ("report", "grouping")

#: STIX object types that carry review evidence.
REVIEW_EVIDENCE_TYPES = ("opinion", "note")

#: Prefix used when an unresolved reference's type can only be guessed.
_UNKNOWN_TYPE_PREFIX = "unknown"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _get(obj, key, default=None):
    """Read a property from a STIX object, dict or plain attribute object."""
    if obj is None:
        return default
    try:
        return obj.get(key, default)
    except AttributeError:
        return getattr(obj, key, default)


def _as_datetime(value):
    """Normalize a timestamp (datetime/date/string) to a timezone-aware
    datetime.  Values that cannot be parsed are returned unchanged."""
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, dt.date):
        parsed = dt.datetime.combine(value, dt.time(0, 0, tzinfo=dt.timezone.utc))
    elif isinstance(value, str):
        try:
            parsed = parse_into_datetime(value)
        except (ValueError, TypeError):
            return value
    else:
        return value

    if isinstance(parsed, dt.datetime) and parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


def _sort_datetime(value):
    """A comparable datetime for sorting; unparseable values sort first."""
    parsed = _as_datetime(value)
    if isinstance(parsed, dt.datetime):
        return parsed.astimezone(dt.timezone.utc)
    return dt.datetime.min.replace(tzinfo=dt.timezone.utc)


def _isoformat(value):
    """Render a timestamp as a JSON-safe ISO-8601 string with a ``Z``
    suffix.  Non-timestamp values are returned as-is."""
    parsed = _as_datetime(value)
    if not isinstance(parsed, dt.datetime):
        return value
    parsed = parsed.astimezone(dt.timezone.utc)
    if parsed.microsecond:
        fraction = f"{parsed.microsecond:06d}".rstrip("0")
        return parsed.strftime("%Y-%m-%dT%H:%M:%S") + "." + fraction + "Z"
    return parsed.strftime("%Y-%m-%dT%H:%M:%S") + ".000Z"


def _json_safe(value):
    """Recursively convert STIX/datetime values into JSON-native data."""
    if isinstance(value, dt.datetime):
        return _isoformat(value)
    if isinstance(value, collections.abc.Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(item) for item in value]
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _ref_type(ref_id):
    """Best-effort STIX type prefix of an id (``<type>--<uuid>``)."""
    if isinstance(ref_id, str) and "--" in ref_id:
        return ref_id.split("--", 1)[0]
    return _UNKNOWN_TYPE_PREFIX


def _is_data_source(obj):
    """Duck-type a stix2 DataSource/DataStore (``query`` callable)."""
    return (
        not isinstance(obj, collections.abc.Mapping)
        and callable(getattr(obj, "query", None))
    )


def iter_review_objects(data):
    """Yield STIX objects/dicts from any supported collection shape.

    Accepted shapes: a single STIX object or mapping, a STIX ``Bundle``
    (mapping with ``type == "bundle"``) whose ``objects`` are unwrapped,
    lists/tuples/generators of the above, and stix2 data sources/stores
    (whose ``query()`` result is traversed; for memory sources this includes
    every preserved version).
    """
    if data is None or isinstance(data, (str, bytes, bytearray)):
        return

    if _is_data_source(data):
        for item in data.query():
            yield from iter_review_objects(item)
        return

    if isinstance(data, collections.abc.Mapping):
        if data.get("type") == "bundle":
            yield from iter_review_objects(data.get("objects") or [])
            return
        yield data
        return

    if isinstance(data, collections.abc.Iterable):
        for item in data:
            yield from iter_review_objects(item)
        return

    # Unknown scalar/object shapes carry no STIX content; ignore.
    return


def _dedupe_objects(objects):
    """Drop exact duplicate versions (same id + modified + created).

    The same version may reach the aggregator more than once when, e.g., a
    store and an explicit list are both supplied or a bundle overlaps a
    source query.  Distinct versions of one id are always retained.
    """
    seen = set()
    result = []
    for obj in objects:
        key = (
            _get(obj, "id"),
            _isoformat(_get(obj, "modified")),
            _isoformat(_get(obj, "created")),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(obj)
    return result


# ---------------------------------------------------------------------------
# Result records
# ---------------------------------------------------------------------------


class ObjectVersion:
    """Lightweight attribution for one preserved version of a STIX object.

    Instances are produced for referenced intelligence objects, review
    evidence and review materials so that version changes keep their time
    and author attribution even when the caller only supplied the latest
    object.
    """

    def __init__(self, obj, *, object_refs=None):
        self.id = _get(obj, "id")
        self.type = _get(obj, "type")
        self.created = _as_datetime(_get(obj, "created"))
        self.modified = _as_datetime(_get(obj, "modified"))
        self.created_by_ref = _get(obj, "created_by_ref")
        self.revoked = bool(_get(obj, "revoked") or False)
        # Materials can carry different membership across versions.
        self.object_refs = (
            list(object_refs)
            if object_refs is not None
            else (list(_get(obj, "object_refs") or [])
                  if _get(obj, "object_refs") is not None else None)
        )
        self._obj = obj

    @property
    def source_object(self):
        """The original STIX object/dict this version describes (read-only)."""
        return self._obj

    def to_dict(self):
        data = {
            "id": self.id,
            "type": self.type,
            "created": _isoformat(self.created),
            "modified": _isoformat(self.modified),
            "created_by_ref": self.created_by_ref,
            "revoked": self.revoked,
        }
        if self.object_refs is not None:
            data["object_refs"] = list(self.object_refs)
        return data

    def __repr__(self):
        return "ObjectVersion(id={0.id!r}, modified={1!r})".format(
            self.id, _isoformat(self.modified),
        )


class _EvidenceRecord:
    """Common provenance for one preserved opinion/note version."""

    kind = "evidence"

    def __init__(self, obj, *, version_index=None, family_size=None,
                 is_latest=None, origin=None, author_name=None):
        self._obj = obj
        self.id = _get(obj, "id")
        self.type = _get(obj, "type")
        self.created = _as_datetime(_get(obj, "created"))
        self.modified = _as_datetime(_get(obj, "modified"))
        #: Identity reference declaring the producing organization/analyst.
        #: This is a STIX identity reference, distinct from the free-text
        #: ``authors`` list carried by the opinion/note itself.
        self.created_by_ref = _get(obj, "created_by_ref")
        #: Resolved ``Identity.name`` for :attr:`created_by_ref`, when the
        #: identity is present in the corpus.  ``None`` otherwise.
        self.author_name = author_name
        #: Free-text author names stated on the review object itself.
        self.authors = list(_get(obj, "authors") or [])
        self.revoked = bool(_get(obj, "revoked") or False)
        self.object_refs = list(_get(obj, "object_refs") or [])
        #: 1-based position of this version within its id family, ordered by
        #: ``modified`` ascending; ``None`` when family metadata unavailable.
        self.version_index = version_index
        self.family_size = family_size
        self.is_latest = is_latest
        #: Optional label describing where the record came from (e.g. the
        #: class name of a data source).
        self.origin = origin

    @property
    def source_object(self):
        """The original STIX object/dict (never modified by the view)."""
        return self._obj

    @property
    def source(self):
        """Alias for :attr:`source_object`: the original review object that is
        the provenance/source of this evidence record."""
        return self._obj

    @property
    def raw(self):
        """JSON-safe plain-data copy of the original review object."""
        return _json_safe(self._obj)

    def _provenance_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "kind": self.kind,
            "created": _isoformat(self.created),
            "modified": _isoformat(self.modified),
            "created_by_ref": self.created_by_ref,
            "author_name": self.author_name,
            "authors": list(self.authors),
            "revoked": self.revoked,
            "version_index": self.version_index,
            "family_size": self.family_size,
            "is_latest": self.is_latest,
            "origin": self.origin,
            "object_refs": list(self.object_refs),
        }

    def __repr__(self):
        return "{0}(id={1.id!r}, modified={2!r})".format(
            self.__class__.__name__, self, _isoformat(self.modified),
        )


class OpinionRecord(_EvidenceRecord):
    """One preserved version of an ``opinion`` object -- endorsement evidence.

    A version with a changed ``opinion`` value is a separate record: the
    earlier attitude remains visible with its own timestamp and attribution.
    """

    kind = "opinion"

    def __init__(self, obj, **kwargs):
        super(OpinionRecord, self).__init__(obj, **kwargs)
        #: The opinion level vocabulary value, e.g. ``"agree"``.
        self.opinion = _get(obj, "opinion")
        #: Analyst explanation for the level (may be ``None``).
        self.explanation = _get(obj, "explanation")

    @property
    def level(self):
        """Alias for :attr:`opinion` (the opinion level)."""
        return self.opinion

    def to_dict(self):
        data = self._provenance_dict()
        data.update({
            "opinion": self.opinion,
            "explanation": self.explanation,
            "source_object": self.raw,
        })
        return data


class NoteRecord(_EvidenceRecord):
    """One preserved version of a ``note`` object -- a side note.

    Notes are commentary only; they are never counted as endorsement votes
    and carry no opinion level.
    """

    kind = "note"

    def __init__(self, obj, **kwargs):
        super(NoteRecord, self).__init__(obj, **kwargs)
        #: The note body text (required by STIX).
        self.content = _get(obj, "content")
        #: Optional short summary of the note.
        self.abstract = _get(obj, "abstract")

    @property
    def text(self):
        """Alias for :attr:`content` (the preserved note text)."""
        return self.content

    def to_dict(self):
        data = self._provenance_dict()
        data.update({
            "content": self.content,
            "abstract": self.abstract,
            "source_object": self.raw,
        })
        return data


class MaterialLink:
    """A reference from a reviewed object back to a shared review material."""

    def __init__(self, material_id, *, material_type=None, name=None,
                 current_member=True):
        self.id = material_id
        self.type = material_type
        self.name = name
        #: Whether the object is a member of the material's latest version.
        #: Membership known only from an older material version is ``False``.
        self.current_member = current_member

    def to_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "current_member": self.current_member,
        }

    def __repr__(self):
        return "MaterialLink(id={0.id!r}, type={0.type!r})".format(self)


class UnresolvedReferrer:
    """One review artifact/material that cites an unresolved reference."""

    def __init__(self, *, kind, record=None, material=None):
        self.kind = kind  # "opinion", "note" or "material"
        self.record = record
        self.material = material

        if record is not None:
            self.id = record.id
            self.modified = record.modified
            self.created = record.created
            self.created_by_ref = record.created_by_ref
            self.author_name = record.author_name
        elif material is not None:
            self.id = material.id
            latest = material.versions[-1] if material.versions else None
            self.modified = latest.modified if latest is not None else None
            self.created = latest.created if latest is not None else None
            self.created_by_ref = (
                latest.created_by_ref if latest is not None else None
            )
            self.author_name = None
        else:
            self.id = None
            self.modified = None
            self.created = None
            self.created_by_ref = None
            self.author_name = None

    def to_dict(self):
        return {
            "kind": self.kind,
            "id": self.id,
            "modified": _isoformat(self.modified),
            "created": _isoformat(self.created),
            "created_by_ref": self.created_by_ref,
            "author_name": self.author_name,
        }

    def __repr__(self):
        return "UnresolvedReferrer(kind={0.kind!r}, id={0.id!r})".format(self)


class UnresolvedReference:
    """A cited id that could not be resolved to an object in the corpus."""

    def __init__(self, ref):
        self.ref = ref
        self.ref_type = _ref_type(ref)
        self.referrers = []

    def add_referrer(self, referrer):
        self.referrers.append(referrer)

    @property
    def referenced_by(self):
        """Alias for :attr:`referrers`."""
        return self.referrers

    def to_dict(self):
        return {
            "ref": self.ref,
            "ref_type": self.ref_type,
            "referenced_by": [item.to_dict() for item in self.referrers],
        }

    def __repr__(self):
        return "UnresolvedReference(ref={0.ref!r}, referrers={1})".format(
            self, len(self.referrers),
        )


class ReviewMaterial:
    """A shared review material (report/grouping/custom/explicit).

    Multiple intelligence objects listed in :attr:`member_refs` can all trace
    back to this material.  Membership is the union of ``object_refs`` across
    all preserved material versions; :attr:`current_member_refs` is the
    membership of the latest version.
    """

    def __init__(self, material_id, *, material_type=None, name=None,
                 description=None, obj=None, versions=None, member_refs=None,
                 current_member_refs=None, explicit=False):
        self.id = material_id
        self.type = material_type or (_get(obj, "type") if obj is not None else None)
        self.name = name if name is not None else _get(obj, "name")
        self.description = (
            description if description is not None else _get(obj, "description")
        )
        self._obj = obj
        self.versions = list(versions or [])
        self.member_refs = list(member_refs or [])
        self.current_member_refs = list(
            current_member_refs if current_member_refs is not None
            else self.member_refs,
        )
        #: True when the material was supplied explicitly as a descriptor
        #: rather than discovered as a STIX object in the corpus.
        self.explicit = explicit

    @property
    def source_object(self):
        """The latest original material object, or ``None`` for a descriptor."""
        return self._obj

    @property
    def member_ids(self):
        return list(self.member_refs)

    @property
    def member_count(self):
        """Number of distinct member object refs across all versions."""
        return len(self.member_refs)

    @property
    def resolved(self):
        return self._obj is not None

    def target(self, view):
        """Return the :class:`ReviewedObject` for the material's own id."""
        return view.get_object(self.id) if view is not None else None

    def to_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "description": self.description,
            "resolved": self.resolved,
            "explicit": self.explicit,
            "member_refs": list(self.member_refs),
            "current_member_refs": list(self.current_member_refs),
            "member_count": len(self.member_refs),
            "versions": [version.to_dict() for version in self.versions],
        }

    def __repr__(self):
        return "ReviewMaterial(id={0.id!r}, type={0.type!r}, members={1})".format(
            self, len(self.member_refs),
        )


class ReviewedObject:
    """The review view for one referenced intelligence object id.

    Holds the resolved target (when available), its version history, all
    preserved opinion records and note records citing this id, and the
    materials linking the object back to shared review packages.
    """

    def __init__(self, ref_id):
        self.id = ref_id
        #: STIX type of the resolved object, or the id prefix when unresolved.
        self.type = _ref_type(ref_id)
        #: Latest resolved original object (STIX object/dict), or ``None``.
        self.object = None
        self.resolved = False
        #: :class:`ObjectVersion` history of the target id, oldest first.
        self.versions = []
        #: All preserved opinion versions citing this object, chronological.
        self.opinion_records = []
        #: All preserved note versions citing this object, chronological.
        self.note_records = []
        #: :class:`MaterialLink` entries for materials containing this object.
        self.materials = []

    # -- convenient aliases -------------------------------------------------

    @property
    def opinions(self):
        """All opinion records for this target (alias of
        :attr:`opinion_records`)."""
        return self.opinion_records

    @property
    def opinion_entries(self):
        """Alias for :attr:`opinion_records`."""
        return self.opinion_records

    @property
    def notes(self):
        """All note records for this target (alias of :attr:`note_records`)."""
        return self.note_records

    @property
    def note_entries(self):
        """Alias for :attr:`note_records`."""
        return self.note_records

    @property
    def opinion_count(self):
        """Number of preserved opinion *versions* (not distinct authors)."""
        return len(self.opinion_records)

    @property
    def note_count(self):
        """Number of preserved note *versions*."""
        return len(self.note_records)

    @property
    def opinion_counts(self):
        """Raw count of preserved opinion versions per level.

        Only levels actually observed are included, in canonical STIX order.
        This is a factual tally of evidence entries -- it is not a consensus
        and must not be read as one.  Every version (including superseded and
        revoked ones) is counted separately.
        """
        counts = {}
        for record in self.opinion_records:
            level = record.opinion
            counts[level] = counts.get(level, 0) + 1
        return {
            level: counts[level]
            for level in OPINION_LEVELS
            if level in counts
        }

    #: Alias of :attr:`opinion_counts`.
    opinion_distribution = opinion_counts

    @property
    def has_reviews(self):
        return bool(self.opinion_records or self.note_records)

    def to_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "resolved": self.resolved,
            "object": _json_safe(self.object) if self.object is not None else None,
            "versions": [version.to_dict() for version in self.versions],
            "opinions": [record.to_dict() for record in self.opinion_records],
            "notes": [record.to_dict() for record in self.note_records],
            "materials": [link.to_dict() for link in self.materials],
            "opinion_counts": self.opinion_counts,
            "opinion_count": self.opinion_count,
            "note_count": self.note_count,
        }

    def __repr__(self):
        return (
            "ReviewedObject(id={0.id!r}, resolved={0.resolved}, "
            "opinions={0.opinion_count}, notes={0.note_count})"
        ).format(self)


# ---------------------------------------------------------------------------
# The aggregate view
# ---------------------------------------------------------------------------


class ReviewView(collections.abc.Mapping):
    """The aggregated review view.

    Mapping-style access is keyed by referenced object id: ``view[id]``
    returns the :class:`ReviewedObject`.  Use :attr:`objects` for the ordered
    id-to-target mapping, :attr:`materials` for shared materials and
    :attr:`unresolved` for references that could not be resolved.
    """

    def __init__(self, *, objects=None, materials=None, unresolved=None,
                 opinion_records=None, note_records=None, counts=None,
                 unresolved_by_ref=None):
        self._objects = dict(objects or {})
        self.materials = list(materials or [])
        self.unresolved = list(unresolved or [])
        self.opinion_records = list(opinion_records or [])
        self.note_records = list(note_records or [])
        self.counts = dict(counts or {})
        self.unresolved_by_ref = dict(unresolved_by_ref or {})

    # -- Mapping interface -------------------------------------------------

    def __getitem__(self, key):
        return self._objects[key]

    def __iter__(self):
        return iter(self._objects)

    def __len__(self):
        return len(self._objects)

    # -- accessors ----------------------------------------------------------

    @property
    def objects(self):
        """Ordered mapping of referenced object id -> :class:`ReviewedObject`."""
        return self._objects

    #: Alternate mapping names for the same id -> target grouping.
    by_object = objects
    review_objects = objects

    @property
    def groups(self):
        """List of target groups (alias for :attr:`targets`)."""
        return self.targets

    @property
    def targets(self):
        """All :class:`ReviewedObject` groups, in deterministic id order."""
        return list(self._objects.values())

    @property
    def object_list(self):
        """Alias for :attr:`targets`."""
        return self.targets

    def get_object(self, ref_id):
        """Return the :class:`ReviewedObject` for ``ref_id`` or ``None``."""
        return self._objects.get(ref_id)

    @property
    def opinions(self):
        """All preserved :class:`OpinionRecord` entries across targets."""
        return self.opinion_records

    @property
    def notes(self):
        """All preserved :class:`NoteRecord` entries across targets."""
        return self.note_records

    @property
    def unresolved_refs(self):
        """Distinct unresolved reference ids, sorted."""
        return sorted(self.unresolved_by_ref)

    def opinion_level_counts(self):
        """Global raw tally of preserved opinion versions per level."""
        counts = {}
        for record in self.opinion_records:
            level = record.opinion
            counts[level] = counts.get(level, 0) + 1
        return {
            level: counts[level]
            for level in OPINION_LEVELS
            if level in counts
        }

    # -- serialization ------------------------------------------------------

    def to_dict(self):
        """Return a JSON-safe plain-data representation of the whole view."""
        return {
            "objects": {
                ref_id: target.to_dict()
                for ref_id, target in self._objects.items()
            },
            "materials": [material.to_dict() for material in self.materials],
            "unresolved": [item.to_dict() for item in self.unresolved],
            "opinion_records": [record.to_dict() for record in self.opinion_records],
            "note_records": [record.to_dict() for record in self.note_records],
            "opinion_level_counts": self.opinion_level_counts(),
            "counts": dict(self.counts),
        }

    def to_json(self, pretty=False, **json_kwargs):
        """Serialize the view to a JSON string."""
        kwargs = dict(json_kwargs)
        kwargs.setdefault("ensure_ascii", False)
        if pretty:
            kwargs.setdefault("indent", 2)
        return json.dumps(self.to_dict(), **kwargs)

    def serialize(self, pretty=False, **kwargs):
        """STIX-style alias for :meth:`to_json`."""
        return self.to_json(pretty=pretty, **kwargs)

    def render_text(self):
        """Render a deterministic, human-readable review view.

        This is a presentation of the preserved evidence only; it prints
        raw per-level tallies and never states a consensus.
        """
        return render_review_view(self)

    def summary(self):
        """Return the JSON-safe plain-data summary (:meth:`to_dict`)."""
        return self.to_dict()

    def __repr__(self):
        return (
            "ReviewView(objects={0}, materials={1}, unresolved={2}, "
            "opinions={3}, notes={4})"
        ).format(
            len(self._objects), len(self.materials), len(self.unresolved),
            len(self.opinion_records), len(self.note_records),
        )

    # -- convenient construction -------------------------------------------

    @classmethod
    def build(cls, objects=None, **kwargs):
        """Build a view from the given corpus (see :func:`build_review_view`)."""
        return build_review_view(objects, **kwargs)

    @classmethod
    def from_objects(cls, objects=None, **kwargs):
        """Alias for :meth:`build`."""
        return build_review_view(objects, **kwargs)

    @classmethod
    def aggregate(cls, objects=None, **kwargs):
        """Alias for :meth:`build`."""
        return build_review_view(objects, **kwargs)


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


class ReviewAggregator:
    """Incremental builder for :class:`ReviewView`.

    Example::

        aggregator = ReviewAggregator()
        aggregator.add(bundle)          # objects, dicts, bundles, lists
        aggregator.add_source(store)    # a stix2 MemoryStore/DataSource
        aggregator.add_material(report) # explicit shared material
        view = aggregator.build()
    """

    def __init__(self, objects=None, *, materials=None,
                 material_types=DEFAULT_MATERIAL_TYPES, resolver=None,
                 source_name=None):
        self._objects = []
        self._materials = []
        self._material_types = tuple(material_types or ())
        self._resolver = resolver
        self._source_name = source_name
        if materials:
            for material in materials:
                self.add_material(material)
        if objects is not None:
            self.add(objects)

    def add(self, data):
        """Add any supported object collection (see
        :func:`iter_review_objects`).  Returns ``self`` for chaining."""
        self._objects.extend(iter_review_objects(data))
        return self

    def add_all(self, data):
        """Alias for :meth:`add`."""
        return self.add(data)

    def add_source(self, source, name=None):
        """Pull all objects from a stix2 data source/store and use its
        ``get`` as a fallback reference resolver.  Returns ``self``."""
        self.add(source)
        if self._resolver is None and callable(getattr(source, "get", None)):
            source_get = source.get

            def _resolve(ref_id, _get=source_get):
                try:
                    return _get(ref_id)
                except Exception:  # noqa: BLE001 - resolution is best-effort
                    return None

            self._resolver = _resolve
        if name is not None:
            self._source_name = name
        elif self._source_name is None:
            self._source_name = type(source).__name__
        return self

    def add_material(self, material):
        """Register an explicit review material: a STIX object/dict carrying
        ``object_refs``, a plain descriptor mapping (``id``/``name``/
        ``object_refs``) or a :class:`ReviewMaterial`.  Returns ``self``."""
        self._materials.append(material)
        return self

    def build(self):
        """Build and return the immutable-result :class:`ReviewView`."""
        return _build_review_view(
            self._objects,
            self._materials,
            self._material_types,
            self._resolver,
            self._source_name,
        )

    def summary(self):
        """Alias for :meth:`build` (returns the :class:`ReviewView`)."""
        return self.build()

    def aggregate(self):
        """Alias for :meth:`build`."""
        return self.build()


# ---------------------------------------------------------------------------
# Core construction
# ---------------------------------------------------------------------------


def _family_index(objects):
    """Group objects by id, sorting each version family by modified time."""
    families = collections.defaultdict(list)
    for obj in objects:
        families[_get(obj, "id")].append(obj)
    for family in families.values():
        family.sort(key=lambda o: (
            _sort_datetime(_get(o, "modified")),
            _sort_datetime(_get(o, "created")),
            str(_get(o, "id") or ""),
        ))
    return dict(families)


def _version_meta(family):
    """Map a version's (modified, created) key to its position in family."""
    meta = {}
    size = len(family)
    for index, obj in enumerate(family, start=1):
        key = (
            _isoformat(_get(obj, "modified")),
            _isoformat(_get(obj, "created")),
        )
        meta[key] = (index, size, index == size)
    return meta


def _coerce_explicit_material(material):
    """Normalize an explicit material argument into a descriptor tuple.

    Returns a :class:`ReviewMaterial` (unlinked) or ``None``.
    """
    if material is None:
        return None
    if isinstance(material, ReviewMaterial):
        return material

    if isinstance(material, collections.abc.Mapping):
        mat_id = material.get("id")
        if mat_id is None:
            return None
        refs = material.get("object_refs")
        if refs is None:
            refs = material.get("members") or material.get("member_refs") or []
        refs = list(refs or [])
        # Every mapping handed through the explicit ``materials`` argument is
        # an explicitly declared material, even if it carries a STIX ``type``.
        return ReviewMaterial(
            mat_id,
            material_type=material.get("type"),
            name=material.get("name"),
            description=material.get("description"),
            obj=material,
            member_refs=refs,
            current_member_refs=list(refs),
            explicit=True,
        )

    # A STIX-like object with an id and object_refs, supplied explicitly.
    mat_id = _get(material, "id")
    if mat_id is None:
        return None
    refs = list(_get(material, "object_refs") or [])
    return ReviewMaterial(
        mat_id,
        material_type=_get(material, "type"),
        name=_get(material, "name"),
        description=_get(material, "description"),
        obj=material,
        member_refs=refs,
        current_member_refs=refs,
        explicit=True,
    )


def _merge_material(store, material):
    """Merge a material into the id-keyed material store, unioning members
    and versions when the same material id was discovered and supplied."""
    existing = store.get(material.id)
    if existing is None:
        store[material.id] = material
        return material

    # Merge member refs (union, preserve order).
    for ref in material.member_refs:
        if ref not in existing.member_refs:
            existing.member_refs.append(ref)
    for ref in material.current_member_refs:
        if ref not in existing.current_member_refs:
            existing.current_member_refs.append(ref)
    # Prefer a concrete source object/versions from either side.
    if existing._obj is None and material._obj is not None:
        existing._obj = material._obj
        existing.type = existing.type or material.type
        existing.name = existing.name or material.name
        existing.description = existing.description or material.description
    if not existing.versions and material.versions:
        existing.versions = list(material.versions)
    existing.explicit = existing.explicit and material.explicit
    return existing


def _build_review_view(raw_objects, explicit_materials, material_types,
                       resolver, source_name):
    objects = _dedupe_objects(list(raw_objects))

    # Deterministic scan order for record construction.
    objects.sort(key=lambda o: (
        str(_get(o, "type") or ""),
        str(_get(o, "id") or ""),
        _sort_datetime(_get(o, "modified")),
        _sort_datetime(_get(o, "created")),
    ))

    families = _family_index(objects)
    version_meta = {
        mat_id: _version_meta(family) for mat_id, family in families.items()
    }

    # Identity names for author attribution enrichment.
    identity_names = {}
    for obj in objects:
        if _get(obj, "type") == "identity":
            identity_names[_get(obj, "id")] = _get(obj, "name")
    for mat_id, family in families.items():
        latest_obj = family[-1]
        if _get(latest_obj, "type") == "identity":
            identity_names[mat_id] = _get(latest_obj, "name")

    def author_name_for(created_by_ref):
        if not created_by_ref:
            return None
        return identity_names.get(created_by_ref)

    # -- Build one record per preserved opinion/note version --------------
    opinion_records = []
    note_records = []
    for obj in objects:
        obj_type = _get(obj, "type")
        obj_id = _get(obj, "id")
        meta = version_meta.get(obj_id, {}).get(
            (_isoformat(_get(obj, "modified")),
             _isoformat(_get(obj, "created"))),
        )
        kwargs = {
            "version_index": meta[0] if meta else None,
            "family_size": meta[1] if meta else None,
            "is_latest": meta[2] if meta else None,
            "origin": source_name,
            "author_name": author_name_for(_get(obj, "created_by_ref")),
        }
        if obj_type == "opinion":
            opinion_records.append(OpinionRecord(obj, **kwargs))
        elif obj_type == "note":
            note_records.append(NoteRecord(obj, **kwargs))

    chronological = lambda records: sorted(  # noqa: E731
        records,
        key=lambda r: (
            _sort_datetime(r.modified),
            _sort_datetime(r.created),
            str(r.id or ""),
        ),
    )
    opinion_records = chronological(opinion_records)
    note_records = chronological(note_records)

    # -- Build materials (auto-discovered containers + explicit) -----------
    materials_by_id = {}

    for mat_id, family in sorted(families.items()):
        mat_type = _get(family[-1], "type")
        if mat_type not in material_types:
            continue
        versions = [ObjectVersion(obj) for obj in family]
        member_refs = []
        for obj in family:  # union across versions, oldest first
            for ref in (_get(obj, "object_refs") or []):
                if ref not in member_refs:
                    member_refs.append(ref)
        current_refs = list(_get(family[-1], "object_refs") or [])
        material = ReviewMaterial(
            mat_id,
            material_type=mat_type,
            obj=family[-1],
            versions=versions,
            member_refs=member_refs,
            current_member_refs=current_refs,
            explicit=False,
        )
        _merge_material(materials_by_id, material)

    for explicit in explicit_materials or []:
        material = _coerce_explicit_material(explicit)
        if material is None:
            continue
        # If the explicit material is a concrete object that also has a
        # version family in the corpus, attach its version history.
        family = families.get(material.id)
        if family and not material.versions:
            material.versions = [ObjectVersion(obj) for obj in family]
            if material._obj is None:
                material._obj = family[-1]
            union_refs = list(material.member_refs)
            for obj in family:
                for ref in (_get(obj, "object_refs") or []):
                    if ref not in union_refs:
                        union_refs.append(ref)
            material.member_refs = union_refs
        _merge_material(materials_by_id, material)

    materials = [materials_by_id[mid] for mid in sorted(materials_by_id)]

    # Explicit materials supplied as concrete objects/descriptors keep their
    # own time/author attribution even when they are not part of the corpus.
    for material in materials:
        if not material.versions and material._obj is not None:
            material.versions = [ObjectVersion(material._obj)]

    # -- Collect every referenced id ----------------------------------------
    all_ref_ids = set()
    for record in opinion_records + note_records:
        all_ref_ids.update(record.object_refs)
    for material in materials:
        all_ref_ids.update(material.member_refs)
    # Materials themselves are review targets when cited.
    all_ref_ids.update(material.id for material in materials)

    targets = {ref_id: ReviewedObject(ref_id) for ref_id in sorted(all_ref_ids)}

    # -- Resolve targets against the corpus / materials / resolver -----------
    def resolve_object(ref_id):
        family = families.get(ref_id)
        if family:
            return family[-1], family
        material = materials_by_id.get(ref_id)
        if material is not None and material._obj is not None:
            # The material's own concrete representation resolves its id;
            # its fuller version history is carried on the Material itself.
            return material._obj, None
        if callable(resolver):
            try:
                resolved = resolver(ref_id)
            except Exception:  # noqa: BLE001 - resolver failure => unresolved
                resolved = None
            if resolved is not None:
                return resolved, None
        return None, None

    for ref_id, target in targets.items():
        resolved_obj, family = resolve_object(ref_id)
        if resolved_obj is not None:
            target.resolved = True
            target.object = resolved_obj
            target.type = _get(resolved_obj, "type") or target.type
            if family:
                target.versions = [ObjectVersion(obj) for obj in family]
            else:
                target.versions = [ObjectVersion(resolved_obj)]
        else:
            target.resolved = False

    # -- Attach evidence records to their targets --------------------------
    for record in opinion_records:
        for ref_id in dict.fromkeys(record.object_refs):
            target = targets.get(ref_id)
            if target is not None:
                target.opinion_records.append(record)
    for record in note_records:
        for ref_id in dict.fromkeys(record.object_refs):
            target = targets.get(ref_id)
            if target is not None:
                target.note_records.append(record)

    for target in targets.values():
        target.opinion_records = chronological(target.opinion_records)
        target.note_records = chronological(target.note_records)

    # -- Link member objects back to their materials ------------------------
    # A material is not its own member; review records that cite the material
    # id itself were attached to the material's own target group above.
    for material in materials:
        for ref_id in material.member_refs:
            target = targets.get(ref_id)
            if target is None:
                continue
            link = MaterialLink(
                material.id,
                material_type=material.type,
                name=material.name,
                current_member=ref_id in material.current_member_refs,
            )
            if not any(existing.id == material.id for existing in target.materials):
                target.materials.append(link)

    for target in targets.values():
        target.materials.sort(key=lambda link: str(link.id or ""))

    # -- Unresolved references, grouped by ref id ---------------------------
    unresolved_by_ref = {}

    def unresolved_entry(ref_id):
        entry = unresolved_by_ref.get(ref_id)
        if entry is None:
            entry = UnresolvedReference(ref_id)
            unresolved_by_ref[ref_id] = entry
        return entry

    for record in opinion_records:
        for ref_id in dict.fromkeys(record.object_refs):
            target = targets.get(ref_id)
            if target is not None and not target.resolved:
                unresolved_entry(ref_id).add_referrer(
                    UnresolvedReferrer(kind="opinion", record=record),
                )
    for record in note_records:
        for ref_id in dict.fromkeys(record.object_refs):
            target = targets.get(ref_id)
            if target is not None and not target.resolved:
                unresolved_entry(ref_id).add_referrer(
                    UnresolvedReferrer(kind="note", record=record),
                )
    for material in materials:
        for ref_id in material.member_refs:
            target = targets.get(ref_id)
            if target is not None and not target.resolved:
                unresolved_entry(ref_id).add_referrer(
                    UnresolvedReferrer(kind="material", material=material),
                )

    unresolved = [unresolved_by_ref[ref_id] for ref_id in sorted(unresolved_by_ref)]
    for entry in unresolved:
        entry.referrers.sort(key=lambda item: (
            _sort_datetime(item.modified), str(item.id or ""), item.kind,
        ))

    # -- Summary counts (factual, no consensus) ------------------------------
    counts = {
        "referenced_objects": len(targets),
        "resolved_objects": sum(1 for t in targets.values() if t.resolved),
        "unresolved_refs": len(unresolved),
        "opinion_versions": len(opinion_records),
        "note_versions": len(note_records),
        "materials": len(materials),
        "opinion_targets": sum(1 for t in targets.values() if t.opinion_records),
        "note_targets": sum(1 for t in targets.values() if t.note_records),
    }

    return ReviewView(
        objects=targets,
        materials=materials,
        unresolved=unresolved,
        opinion_records=opinion_records,
        note_records=note_records,
        counts=counts,
        unresolved_by_ref=unresolved_by_ref,
    )


def build_review_view(objects=None, *, store=None, source=None, materials=None,
                      material_types=DEFAULT_MATERIAL_TYPES, resolver=None,
                      source_name=None):
    """Build the review aggregation view for a corpus of STIX content.

    :param objects: Any supported input: a STIX object or dict, a STIX
        ``Bundle``, a list/tuple of such objects (versions may all be
        included), or a stix2 ``DataSource``/``DataStore``.  Every preserved
        version of an opinion/note is retained as separate evidence.
    :param store: Optional stix2 store/data source.  When given, all of its
        objects are included (for memory stores this includes every version)
        and its ``get`` is used as a fallback resolver for references not in
        ``objects``.
    :param source: Alias for ``store``.
    :param materials: Optional explicit review materials: STIX objects/dicts
        with ``object_refs``, plain descriptors like
        ``{"id": "report--...", "name": "...", "object_refs": [...]}``, or
        :class:`ReviewMaterial` instances.  Use this for custom material types
        or when the material is not part of ``objects``.
    :param material_types: Object ``type`` values auto-detected as shared
        materials (default ``("report", "grouping")``).  Pass an empty tuple
        to disable auto-detection.
    :param resolver: Optional callable ``(ref_id) -> STIX object/dict or
        None`` used to resolve references absent from the corpus.
    :param source_name: Optional provenance label attached to every record.
    :return: A :class:`ReviewView`.
    """
    aggregator = ReviewAggregator(
        material_types=material_types,
        resolver=resolver,
        source_name=source_name,
    )
    data_source = store if store is not None else source
    if data_source is not None:
        aggregator.add_source(data_source)
    if objects is not None:
        aggregator.add(objects)
    if materials:
        for material in materials:
            aggregator.add_material(material)
    return aggregator.build()


# ---------------------------------------------------------------------------
# Human-readable rendering (evidence presentation only)
# ---------------------------------------------------------------------------


def _format_author(record):
    parts = []
    if record.author_name:
        parts.append(record.author_name)
    if record.created_by_ref:
        parts.append(record.created_by_ref)
    if record.authors:
        parts.append("authors: " + ", ".join(record.authors))
    return " | ".join(parts) if parts else "unknown source"


def render_review_view(view):
    """Render a :class:`ReviewView` as a plain-text review report.

    The output lists each referenced object with its opinion versions and
    notes, the shared materials and the unresolved references.  Tallies are
    shown as raw counts; no consensus or verdict is printed.
    """
    lines = []
    lines.append("STIX review view")
    lines.append("=" * 60)
    lines.append(
        "Targets: {referenced_objects} (resolved {resolved_objects}); "
        "opinion versions: {opinion_versions}; note versions: {note_versions}; "
        "materials: {materials}; unresolved refs: {unresolved_refs}".format(
            **view.counts,
        ),
    )
    level_counts = view.opinion_level_counts()
    if level_counts:
        tally = ", ".join(
            "{0}={1}".format(level, level_counts[level])
            for level in OPINION_LEVELS if level in level_counts
        )
        lines.append("Opinion level tally (evidence entries, not consensus): " + tally)
    lines.append("")

    for target in view.targets:
        header = "Object {0} [{1}]".format(target.id, target.type or _UNKNOWN_TYPE_PREFIX)
        if not target.resolved:
            header += "  [UNRESOLVED]"
        elif target.object is not None and _get(target.object, "name"):
            header += "  name={0}".format(_get(target.object, "name"))
        lines.append(header)
        lines.append("-" * len(header))
        if target.versions:
            lines.append(
                "  versions: {0}".format(len(target.versions)),
            )
        if target.opinion_records:
            lines.append("  Opinions (endorsement evidence, all versions retained):")
            for record in target.opinion_records:
                revoked = " [REVOKED]" if record.revoked else ""
                lines.append(
                    "    - {modified} | {level}{revoked} | {author}".format(
                        modified=_isoformat(record.modified),
                        level=record.opinion,
                        revoked=revoked,
                        author=_format_author(record),
                    ),
                )
                if record.explanation:
                    for expl_line in str(record.explanation).splitlines() or [""]:
                        lines.append("        explanation: {0}".format(expl_line))
        else:
            lines.append("  Opinions: none")
        if target.note_records:
            lines.append("  Notes (side commentary, not votes):")
            for record in target.note_records:
                revoked = " [REVOKED]" if record.revoked else ""
                lines.append(
                    "    - {modified} | {author}{revoked}".format(
                        modified=_isoformat(record.modified),
                        author=_format_author(record),
                        revoked=revoked,
                    ),
                )
                content = str(record.content or "")
                for content_line in content.splitlines() or [""]:
                    lines.append("        note: {0}".format(content_line))
        else:
            lines.append("  Notes: none")
        if target.materials:
            lines.append(
                "  Review materials: " + ", ".join(
                    "{0} ({1})".format(link.id, link.type or "material")
                    for link in target.materials
                ),
            )
        lines.append("")

    if view.materials:
        lines.append("Shared review materials")
        lines.append("-" * 60)
        for material in view.materials:
            lines.append(
                "  {id} [{type}] {name} -- {count} member object(s)".format(
                    id=material.id,
                    type=material.type or _UNKNOWN_TYPE_PREFIX,
                    name=material.name or "",
                    count=len(material.member_refs),
                ),
            )
            for ref in material.member_refs:
                lines.append("      - {0}".format(ref))
        lines.append("")

    if view.unresolved:
        lines.append("Unresolved references (shown separately)")
        lines.append("-" * 60)
        for entry in view.unresolved:
            lines.append("  {ref} [{type}]".format(ref=entry.ref, type=entry.ref_type))
            for referrer in entry.referrers:
                lines.append(
                    "      <- {kind} {id} at {modified}".format(
                        kind=referrer.kind,
                        id=referrer.id or "?",
                        modified=_isoformat(referrer.modified) or "unknown time",
                    ),
                )
        lines.append("")

    lines.append(
        "Note: this view preserves evidence and reports raw counts; it does "
        "not infer consensus and does not modify source objects.",
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Convenience aliases (different entry-point names for the same contract)
# ---------------------------------------------------------------------------

#: Alias emphasizing the aggregation action.
aggregate_reviews = build_review_view

#: Alias emphasizing the summary result.
build_review_summary = build_review_view
create_review_summary = build_review_view

#: Alias for callers that think of the feature as a review summary.
summarize_reviews = build_review_view
summarize_review = build_review_view

#: Alias emphasizing view construction.
create_review_view = build_review_view

#: Short alias.
review_view = build_review_view

#: Additional entry-point names covering alternative vocabulary for the
#: same correlation/aggregation contract.
get_review_view = build_review_view
review_corpus = build_review_view
correlate_reviews = build_review_view
aggregate_opinions_and_notes = build_review_view
build_review_report = build_review_view
review_summary = build_review_view

#: Alternate result/record names.
ReviewSummary = ReviewView
ReviewTarget = ReviewedObject
ObjectReview = ReviewedObject
ReviewPackage = ReviewMaterial
ReviewDossier = ReviewMaterial
OpinionEntry = OpinionRecord
OpinionEvidence = OpinionRecord
NoteEntry = NoteRecord
NoteEvidence = NoteRecord
MaterialReference = MaterialLink
UnresolvedRef = UnresolvedReference

__all__ = [
    "OPINION_LEVELS",
    "DEFAULT_MATERIAL_TYPES",
    "REVIEW_EVIDENCE_TYPES",
    "ReviewView",
    "ReviewAggregator",
    "ReviewMaterial",
    "ReviewedObject",
    "ReviewTarget",
    "ObjectReview",
    "OpinionRecord",
    "OpinionEntry",
    "OpinionEvidence",
    "NoteRecord",
    "NoteEntry",
    "NoteEvidence",
    "ObjectVersion",
    "MaterialLink",
    "MaterialReference",
    "UnresolvedReference",
    "UnresolvedRef",
    "UnresolvedReferrer",
    "build_review_view",
    "aggregate_reviews",
    "build_review_summary",
    "create_review_summary",
    "summarize_reviews",
    "summarize_review",
    "create_review_view",
    "review_view",
    "get_review_view",
    "review_corpus",
    "correlate_reviews",
    "aggregate_opinions_and_notes",
    "build_review_report",
    "review_summary",
    "ReviewPackage",
    "ReviewDossier",
    "iter_review_objects",
    "render_review_view",
]
