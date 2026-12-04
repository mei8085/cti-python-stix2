"""Migration of STIX 2.0 observed-data objects to the STIX 2.1 style.

STIX 2.0 stores the cyber-observable objects (SCOs) belonging to an
observed-data object *inline*, in its ``objects`` dictionary, where each
object is keyed by a local label (``"0"``, ``"1"``, ...).  References
between those objects use those local labels, so they only make sense inside
the observed-data object that contains them.

STIX 2.1 instead requires SCOs to be standalone, independently referenceable
objects with their own STIX IDs; an observed-data object points at them with
its ``object_refs`` property (the inline ``objects`` property is deprecated).

The functions in this module perform that conversion while:

* preserving the observation semantics (``first_observed``, ``last_observed``
  and ``number_observed`` are carried over untouched);
* keeping every original association: a local label inside one observed-data
  object is translated to the STIX ID generated for *that same* object, and a
  label used in two different observed-data objects never collapses the two
  targets into one identity;
* following the STIX 2.1 deterministic-ID rules, so genuinely identical
  content consistently yields the same STIX ID;
* refusing to silently invent or drop a target when a local reference cannot
  be resolved (see :class:`~stix2.exceptions.UnresolvableReferenceError`),
  instead of emitting a package that looks complete but has changed
  associations.
"""

import copy
import uuid

from ..base import SCO_DET_ID_NAMESPACE
from ..canonicalization.Canonicalize import canonicalize
from ..exceptions import UnresolvableReferenceError

# The STIX 2.0 -> 2.1 property renames which apply to specific SCO types.
# Only properties whose *name* changed are listed here; properties that were
# simply added or removed are handled when the STIX 2.1 objects are built.
_SCO_PROPERTY_RENAMES = {
    "file": {
        # A file's own timestamps were renamed (the SDO created/modified
        # semantics do not apply to SCOs).
        "created": "ctime",
        "modified": "mtime",
        "accessed": "atime",
    },
    "directory": {
        "created": "ctime",
        "modified": "mtime",
        "accessed": "atime",
    },
    "process": {
        "created": "created_time",
        # In 2.0 the executable image was binary_ref; 2.1 uses image_ref.
        "binary_ref": "image_ref",
    },
    "network-traffic": {
        "encapsulates_by_ref": "encapsulated_by_ref",
    },
    "user-account": {
        "password_last_changed": "credential_last_changed",
    },
    "windows-registry-key": {
        "modified": "modified_time",
    },
}

# Properties on a STIX 2.0 SCO which are not converted as ordinary fields.
# Local-reference handling, "type" and "extensions" are dealt with
# separately.
_SCO_RESERVED_KEYS = {"type", "extensions"}

# STIX 2.0 properties which no longer exist on the STIX 2.1 version of an
# object or extension.  They cannot be represented on the migrated object, so
# they are removed and each removal is recorded in the migration diagnostics;
# the original object is retained on the migration result for full
# traceability.  Keyed by object type, with extension removals nested under
# "extensions".
_PROPERTY_REMOVALS = {
    "file": ["is_encrypted", "encryption_algorithm", "decryption_key"],
    "process": ["arguments", "name"],
    "extensions": {
        "archive-ext": ["version"],
        "raster-image-ext": ["image_compression_algorithm"],
        "socket-ext": ["protocol_family"],
    },
}


def _is_ref_property(prop_name):
    """Whether a STIX 2.0 SCO property holds (a list of) local references.

    STIX 2.0 cyber observables use ``*_ref`` / ``*_refs`` properties whose
    values are keys into the enclosing observed-data ``objects`` dictionary.
    The SDO-level ``object_marking_refs`` uses full STIX IDs even in 2.0, so
    it is deliberately excluded.
    """
    return prop_name != "object_marking_refs" and (
        prop_name.endswith("_ref") or prop_name.endswith("_refs")
    )


def _iter_ref_values(prop_name, prop_value):
    """Yield the local labels referenced by one reference property value."""
    if prop_name.endswith("_refs"):
        if isinstance(prop_value, list):
            for ref in prop_value:
                yield ref
    elif prop_value is not None:
        yield prop_value


class ObservedDataMigration(object):
    """The result of migrating a single STIX 2.0 observed-data object.

    Attributes:
        observed_data: The migrated STIX 2.1 observed-data object, as a
            dictionary using ``object_refs`` (the deprecated inline
            ``objects`` property is removed).
        objects: The standalone STIX 2.1 SCOs extracted from the inline
            ``objects`` dictionary, as dictionaries keyed by their STIX IDs.
            Identical content is represented by a single object.
        diagnostics: A list of human-readable notes about decisions taken
            during migration.  Unresolvable references are never recorded
            here silently; they raise ``UnresolvableReferenceError`` instead.
        original: The (unchanged) input observed-data object, for tracing the
            migrated content back to the source material.
    """

    def __init__(self, observed_data, objects, diagnostics, original):
        self.observed_data = observed_data
        self.objects = objects
        self.diagnostics = diagnostics
        self.original = original

    def bundle_objects(self):
        """All objects to place in a STIX 2.1 bundle.

        The standalone SCOs come first (in the order of their first
        appearance) followed by the observed-data object referencing them.
        """
        return list(self.objects.values()) + [self.observed_data]

    def __repr__(self):
        return (
            "ObservedDataMigration(observed_data_id={!r}, "
            "num_objects={}, num_diagnostics={})".format(
                self.observed_data.get("id"),
                len(self.objects),
                len(self.diagnostics),
            )
        )


def _json_serializable(value):
    """Normalize migrated property values for the JSON canonicalizer.

    Input values originate from parsed JSON, so they are already plain
    strings/numbers/lists/dicts; this mainly guards nested structures.
    """
    if isinstance(value, dict):
        return {k: _json_serializable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_serializable(v) for v in value]
    return value


def _id_contributing_properties(sco_type):
    """The STIX 2.1 ID-contributing property names for an SCO type."""
    from .. import registry  # local import to avoid an import cycle

    cls = registry.class_for_type(sco_type, "2.1", "observables")
    if cls is None:
        # Unknown/custom type: no spec-defined contributing properties.
        return []
    return list(getattr(cls, "_id_contributing_properties", []) or [])


def _generate_id(sco_type, contributing):
    """Generate a STIX 2.1 SCO ID from its ID-contributing properties.

    Returns ``(id, deterministic)``.  With no contributing information, STIX
    mandates a random UUIDv4 fallback, so two content-less objects are never
    treated as the same identity.
    """
    if contributing:
        data = canonicalize(_json_serializable(contributing), utf8=False)
        uuid5 = uuid.uuid5(SCO_DET_ID_NAMESPACE, data)
        return "{}--{}".format(sco_type, str(uuid5)), True

    return "{}--{}".format(sco_type, uuid.uuid4()), False


def _resolve_ref(local_ref, local_key_to_id, source_context, prop_name,
                 observed_data_id, valid_keys):
    """Translate one local label into a STIX ID, or raise with diagnostics."""
    resolved = local_key_to_id.get(local_ref)
    if resolved is not None:
        return resolved

    raise UnresolvableReferenceError(
        ref=local_ref,
        source_id=source_context.get("id"),
        source_type=source_context.get("type"),
        prop_name=prop_name,
        observed_data_id=observed_data_id,
        valid_keys=valid_keys,
    )


def _rewrite_extension_refs(extensions, local_key_to_id, source_context,
                            observed_data_id, valid_keys):
    """Rewrite local references inside an SCO's extensions dictionary."""
    for ext_value in extensions.values():
        if not isinstance(ext_value, dict):
            continue
        for prop_name, prop_value in list(ext_value.items()):
            if not (prop_name.endswith("_ref") or
                    prop_name.endswith("_refs")):
                continue

            if prop_name.endswith("_refs"):
                if not isinstance(prop_value, list):
                    continue
                ext_value[prop_name] = [
                    _resolve_ref(
                        ref, local_key_to_id, source_context, prop_name,
                        observed_data_id, valid_keys,
                    )
                    for ref in prop_value
                ]
            else:
                ext_value[prop_name] = _resolve_ref(
                    prop_value, local_key_to_id, source_context, prop_name,
                    observed_data_id, valid_keys,
                )


def _parse_object_selector(selector):
    """Split a granular-marking selector that targets an inline SCO.

    STIX 2.0 observed-data granular markings may use selectors of the form
    ``objects.<local-key>.<property...>`` (or ``objects.<local-key>`` for the
    whole object).  Returns ``(local_key, relative_selector)`` where the
    relative selector is the part meaningful on the standalone SCO (``None``
    marks the entire object).  Returns ``None`` if the selector does not
    target an inline object.
    """
    parts = selector.split(".")
    if parts[0] != "objects" or len(parts) < 2:
        return None

    local_key = parts[1]
    if len(parts) == 2:
        # The selector targets the whole inline object.
        return local_key, None
    return local_key, ".".join(parts[2:])


def _migrate_granular_markings(observed_data, standalone, local_key_to_id,
                               observed_data_id, diagnostics):
    """Move object-targeting granular markings onto the standalone SCOs.

    A STIX 2.0 observed-data object can carry granular markings whose
    selectors reach into its inline ``objects`` (e.g.
    ``objects.0.name``).  Once those objects are standalone those selectors
    no longer resolve, so each such marking is relocated to the matching SCO
    with an SCO-relative selector.  Markings that target observed-data-level
    properties stay on the observed-data object.  A selector referencing an
    unknown local key raises UnresolvableReferenceError.

    ``standalone`` is the deduplicated set of migrated SCOs, keyed by final
    STIX ID; markings are always applied to the canonical object for an ID,
    so deduplicated objects correctly accumulate one another's markings.
    """
    granular = observed_data.get("granular_markings")
    if not isinstance(granular, list):
        return

    retained = []
    for marking in granular:
        if not isinstance(marking, dict) or \
                not isinstance(marking.get("selectors"), list):
            retained.append(marking)
            continue

        object_selectors = []
        other_selectors = []
        unknown = None
        for selector in marking["selectors"]:
            parsed = _parse_object_selector(selector)
            if parsed is None:
                other_selectors.append(selector)
                continue
            local_key, _relative = parsed
            if local_key not in local_key_to_id:
                unknown = (selector, local_key)
                break
            object_selectors.append(parsed)

        if unknown is not None:
            selector, local_key = unknown
            raise UnresolvableReferenceError(
                ref=local_key,
                source_id=observed_data_id,
                source_type="observed-data",
                prop_name="granular_markings.selectors",
                observed_data_id=observed_data_id,
                valid_keys=sorted(local_key_to_id),
            )

        if not object_selectors:
            retained.append(marking)
            continue

        # Relocate the object-targeting selectors to their SCOs.  A selector
        # of exactly "objects.<key>" marks the whole object, which STIX 2.1
        # expresses with object_marking_refs rather than a granular selector.
        per_sco = {}
        whole_object = {}
        for local_key, relative in object_selectors:
            if relative is None:
                whole_object.setdefault(local_key, set()).add(
                    marking["marking_ref"],
                )
            else:
                per_sco.setdefault(local_key, []).append(relative)

        for local_key, relatives in per_sco.items():
            sco = standalone[local_key_to_id[local_key]]
            sco.setdefault("granular_markings", [])
            sco["granular_markings"].append({
                "marking_ref": marking["marking_ref"],
                "selectors": relatives,
            })

        for local_key, marking_refs in whole_object.items():
            sco = standalone[local_key_to_id[local_key]]
            existing = sco.setdefault("object_marking_refs", [])
            for marking_ref in marking_refs:
                if marking_ref not in existing:
                    existing.append(marking_ref)

        # Any non-object selectors remain on the observed-data object.
        if other_selectors:
            retained_marking = dict(marking)
            retained_marking["selectors"] = other_selectors
            retained.append(retained_marking)
        else:
            diagnostics.append(
                "A granular marking ({marking}) with object-targeting "
                "selectors was moved from observed-data '{od_id}' onto the "
                "referenced standalone object(s).".format(
                    marking=marking.get("marking_ref"),
                    od_id=observed_data_id,
                ),
            )

    if retained:
        observed_data["granular_markings"] = retained
    else:
        observed_data.pop("granular_markings", None)


def _rewrite_sco_refs(migrated, local_key_to_id, observed_data_id,
                      valid_keys):
    """Rewrite all local references in a prepared SCO to STIX IDs."""
    source_context = {"type": migrated.get("type"), "id": migrated.get("id")}

    for prop_name, prop_value in list(migrated.items()):
        if prop_name in _SCO_RESERVED_KEYS:
            continue
        if not _is_ref_property(prop_name):
            continue

        if prop_name.endswith("_refs"):
            if not isinstance(prop_value, list):
                continue
            migrated[prop_name] = [
                _resolve_ref(
                    ref, local_key_to_id, source_context, prop_name,
                    observed_data_id, valid_keys,
                )
                for ref in prop_value
            ]
        else:
            migrated[prop_name] = _resolve_ref(
                prop_value, local_key_to_id, source_context, prop_name,
                observed_data_id, valid_keys,
            )

    extensions = migrated.get("extensions")
    if isinstance(extensions, dict):
        _rewrite_extension_refs(
            extensions, local_key_to_id, source_context,
            observed_data_id, valid_keys,
        )


def _prepare_sco(local_key, sco, observed_data_id, diagnostics):
    """Apply the structural STIX 2.0 -> 2.1 conversions to one inline SCO.

    Property renames and removals are applied on a deep copy (the input is
    never mutated); each removal is recorded in ``diagnostics``.  References
    are *not* rewritten here.
    """
    if not isinstance(sco, dict) or "type" not in sco:
        raise ValueError(
            "The inline object keyed by {!r} in observed-data {!r} is not a "
            "STIX cyber-observable object with a 'type' property.".format(
                local_key, observed_data_id,
            ),
        )
    migrated = copy.deepcopy(sco)
    sco_type = migrated["type"]

    for old_name, new_name in _SCO_PROPERTY_RENAMES.get(sco_type, {}).items():
        if old_name in migrated:
            migrated[new_name] = migrated.pop(old_name)

    for removed in _PROPERTY_REMOVALS.get(sco_type, []):
        if removed in migrated:
            del migrated[removed]
            diagnostics.append(
                "Property {prop!r} was removed from the STIX 2.1 "
                "'{sco_type}' object and could not be carried onto object "
                "'{sco_id}' (local key {key!r}) in observed-data "
                "'{od_id}'; the value is preserved in the original source "
                "material.".format(
                    prop=removed, sco_type=sco_type,
                    sco_id=migrated.get("id", "<unassigned>"),
                    key=local_key, od_id=observed_data_id,
                ),
            )

    extensions = migrated.get("extensions")
    if isinstance(extensions, dict):
        ext_removals = _PROPERTY_REMOVALS.get("extensions", {})
        for ext_name, ext_value in list(extensions.items()):
            for removed in ext_removals.get(ext_name, []):
                if isinstance(ext_value, dict) and removed in ext_value:
                    del ext_value[removed]
                    diagnostics.append(
                        "Property {prop!r} was removed from the STIX 2.1 "
                        "'{ext_name}' extension of the '{sco_type}' object "
                        "(local key {key!r}) in observed-data '{od_id}'; "
                        "the value is preserved in the original source "
                        "material.".format(
                            prop=removed, ext_name=ext_name,
                            sco_type=sco_type, key=local_key,
                            od_id=observed_data_id,
                        ),
                    )

    return migrated


def _contributing_ref_dependencies(migrated):
    """Local labels referenced by an ID-contributing property."""
    deps = set()
    for name in _id_contributing_properties(migrated["type"]):
        value = migrated.get(name)
        if name == "extensions" and isinstance(value, dict):
            for ext_value in value.values():
                if not isinstance(ext_value, dict):
                    continue
                for ext_prop, ext_val in ext_value.items():
                    if ext_prop.endswith("_ref") or \
                            ext_prop.endswith("_refs"):
                        deps.update(_iter_ref_values(ext_prop, ext_val))
        elif _is_ref_property(name) and value is not None:
            deps.update(_iter_ref_values(name, value))
    return deps


def _contributing_values(migrated, local_key_to_id):
    """Build the ID-contributing dict with references rewritten to STIX IDs."""
    contributing = {}
    for name in _id_contributing_properties(migrated["type"]):
        if name not in migrated:
            continue
        value = migrated[name]

        if name == "extensions" and isinstance(value, dict):
            value = _rewritten_substructure(value, local_key_to_id)
        elif _is_ref_property(name):
            if name.endswith("_refs") and isinstance(value, list):
                value = [local_key_to_id[ref] for ref in value]
            else:
                value = local_key_to_id[value]

        contributing[name] = value
    return contributing


def _rewritten_substructure(value, local_key_to_id):
    """Rewrite local labels inside a copied nested structure to STIX IDs."""
    if isinstance(value, dict):
        result = {}
        for key, sub in value.items():
            if key.endswith("_ref") and isinstance(sub, str):
                result[key] = local_key_to_id.get(sub, sub)
            elif key.endswith("_refs") and isinstance(sub, list):
                result[key] = [
                    local_key_to_id.get(item, item) if isinstance(item, str)
                    else item
                    for item in sub
                ]
            else:
                result[key] = _rewritten_substructure(sub, local_key_to_id)
        return result
    if isinstance(value, list):
        return [
            _rewritten_substructure(item, local_key_to_id)
            for item in value
        ]
    return value


def migrate_observed_data(observed_data, allow_custom=True):
    """Migrate one STIX 2.0 observed-data object to the STIX 2.1 style.

    Args:
        observed_data: A STIX 2.0 observed-data object, either a dictionary or
            a parsed ``stix2.v20.ObservedData`` instance.  It must use the
            inline ``objects`` property.
        allow_custom: Whether custom SCO types/properties are permitted.
            Custom objects are migrated as-is (their references are still
            rewritten and they receive a STIX ID); when False, the migrated
            objects are constructed through the STIX 2.1 classes so that
            custom content raises the usual errors.

    Returns:
        ObservedDataMigration: The migration result, containing the new
            observed-data object (using ``object_refs``) and the standalone
            SCOs it references.

    Raises:
        ValueError: If the input is not an observed-data object carrying the
            inline ``objects`` property.
        UnresolvableReferenceError: If an inline SCO references a local key
            that does not exist in the same ``objects`` dictionary.
    """
    original = observed_data
    if hasattr(observed_data, "_inner"):
        # A parsed stix2 object: work on a plain dict copy.  Inline SCOs are
        # themselves parsed objects, so flatten them to plain dictionaries
        # (dropping the parser's bookkeeping keys, e.g. "_valid_refs").
        observed_data = copy.deepcopy(observed_data._inner)
        if isinstance(observed_data.get("objects"), dict):
            def _plain(value):
                if hasattr(value, "_inner"):
                    value = value._inner
                value = copy.deepcopy(value)
                if isinstance(value, dict):
                    # Drop parser bookkeeping keys such as "_valid_refs".
                    value = {k: v for k, v in value.items()
                             if not k.startswith("_")}
                return value

            observed_data["objects"] = {
                key: _plain(value)
                for key, value in observed_data["objects"].items()
            }
    else:
        observed_data = copy.deepcopy(observed_data)

    if not isinstance(observed_data, dict) or \
            observed_data.get("type") != "observed-data":
        raise ValueError(
            "migrate_observed_data() expects a STIX observed-data object, "
            "got: {!r}".format(type(original)),
        )

    if "objects" not in observed_data or not observed_data["objects"]:
        raise ValueError(
            "observed-data object {!r} has no inline 'objects' property to "
            "migrate; only STIX 2.0 observed-data objects with inline "
            "objects can be migrated.".format(observed_data.get("id")),
        )

    if "object_refs" in observed_data:
        raise ValueError(
            "observed-data object {!r} already uses 'object_refs'; there is "
            "nothing to migrate.".format(observed_data.get("id")),
        )

    objects = observed_data["objects"]
    if not isinstance(objects, dict):
        raise ValueError(
            "The 'objects' property of observed-data {!r} must be a "
            "dictionary.".format(observed_data.get("id")),
        )

    observed_data_id = observed_data.get("id")
    valid_keys = list(objects.keys())
    diagnostics = []

    # Pass 1: structurally convert every inline object (property renames) on
    # independent deep copies.  Local labels are scoped to *this*
    # observed-data object, so the same label in another observed-data object
    # gets its own independent mapping and can never merge the two targets.
    prepared = {
        local_key: _prepare_sco(
            local_key, sco, observed_data_id, diagnostics,
        )
        for local_key, sco in objects.items()
    }

    # Pass 2: assign every object its final STIX ID *before* touching any
    # reference.  That ordering matters: an object can lose its deterministic
    # ID to a collision fallback (see below), and an incoming reference must
    # then point at the replacement ID.  References are therefore rewritten in
    # a single later pass against the finalized mapping.
    #
    # A deterministic ID can depend on a reference property (e.g.
    # network-traffic's src_ref), so IDs are resolved in dependency order.
    local_key_to_id = {}

    def _compute_id(local_key):
        """Compute an ID from an object's (rewritten) contributing props."""
        migrated = prepared[local_key]
        contributing = _contributing_values(migrated, local_key_to_id)
        sco_id, deterministic = _generate_id(migrated["type"], contributing)
        return sco_id, deterministic

    # Objects with no contributing-reference dependencies resolve directly.
    pending = set(prepared)
    for local_key, migrated in prepared.items():
        if not _contributing_ref_dependencies(migrated):
            sco_id, deterministic = _compute_id(local_key)
            local_key_to_id[local_key] = sco_id
            pending.discard(local_key)
            if not deterministic:
                diagnostics.append(
                    "Object {key!r} (type '{sco_type}') in observed-data "
                    "'{od_id}' has no STIX 2.1 ID-contributing properties; "
                    "a random UUIDv4 ID was generated, so it cannot be merged "
                    "with any other object by identity.".format(
                        key=local_key, sco_type=migrated["type"],
                        od_id=observed_data_id,
                    ),
                )

    # Resolve the remaining objects as their dependencies become available.
    # A dependency on an unknown local key can never resolve; such objects are
    # left for the rewrite pass below to diagnose.
    progress = True
    while pending and progress:
        progress = False
        for local_key in list(pending):
            migrated = prepared[local_key]
            deps = _contributing_ref_dependencies(migrated)
            if any(dep not in prepared for dep in deps):
                continue
            if all(dep in local_key_to_id for dep in deps):
                sco_id, _ = _compute_id(local_key)
                local_key_to_id[local_key] = sco_id
                pending.discard(local_key)
                progress = True

    # Anything still pending (with all-known dependencies) sits on a
    # contributing-reference cycle, which has no deterministic ordering. Break
    # it with random UUIDv4 IDs, the STIX-mandated fallback.
    for local_key in list(pending):
        migrated = prepared[local_key]
        if any(dep not in prepared
               for dep in _contributing_ref_dependencies(migrated)):
            continue
        random_id, _ = _generate_id(migrated["type"], {})
        local_key_to_id[local_key] = random_id
        diagnostics.append(
            "Object {key!r} (type '{sco_type}') in observed-data '{od_id}' "
            "is part of a reference cycle of ID-contributing properties; a "
            "random UUIDv4 ID '{new_id}' was assigned because no "
            "deterministic ordering exists.".format(
                key=local_key, sco_type=migrated["type"],
                od_id=observed_data_id, new_id=random_id,
            ),
        )

    # Pass 3: deterministic-ID collision handling.  Two genuinely identical
    # objects correctly share one ID and are stored once.  Two objects that
    # produced the same deterministic ID but differ in their remaining content
    # must stay distinct: the later object gets a random fallback ID.  This
    # runs before reference rewriting, so every reference ends up consistent.
    id_to_content = {}
    for local_key in objects:
        migrated = prepared[local_key]
        if local_key not in local_key_to_id:
            # Its contributing target was an unknown local key; give it an ID
            # now.  The rewrite pass below will raise the diagnostic error.
            sco_id, _ = _generate_id(migrated["type"], {})
            local_key_to_id[local_key] = sco_id

        candidate_id = local_key_to_id[local_key]
        if candidate_id in id_to_content and \
                id_to_content[candidate_id] != migrated:
            new_id, _ = _generate_id(migrated["type"], {})
            local_key_to_id[local_key] = new_id
            diagnostics.append(
                "Object {key!r} (type '{sco_type}') in observed-data "
                "'{od_id}' shares the deterministic ID {old_id!r} of a "
                "content-different object; assigned a distinct random ID "
                "'{new_id}' so the two observations are not conflated.".format(
                    key=local_key, sco_type=migrated["type"],
                    od_id=observed_data_id, old_id=candidate_id,
                    new_id=new_id,
                ),
            )
            candidate_id = new_id
        id_to_content.setdefault(candidate_id, migrated)

    # Pass 4: rewrite every local reference (contributing or not) against the
    # finalized STIX IDs.  This validates every reference and attaches the
    # precise source object/property to any failure, raising
    # UnresolvableReferenceError before a result is returned.
    for local_key, migrated in prepared.items():
        migrated["id"] = local_key_to_id[local_key]
        _rewrite_sco_refs(
            migrated, local_key_to_id, observed_data_id, valid_keys,
        )

    # Build the deduplicated standalone set, keyed by final STIX ID.
    standalone = {}
    for local_key in objects:
        migrated = prepared[local_key]
        standalone[migrated["id"]] = migrated

    # Pass 5: rebuild the observed-data object around object_refs.
    migrated_od = {
        key: value
        for key, value in observed_data.items()
        if key != "objects"
    }
    migrated_od["spec_version"] = "2.1"
    # Preserve the order in which the inline objects were declared.
    migrated_od["object_refs"] = [
        local_key_to_id[local_key] for local_key in objects
    ]

    # Pass 6: relocate granular markings whose selectors reach into the former
    # inline objects onto the now-standalone SCOs, so no marking keeps a
    # selector that points at a non-existent "objects" property.
    _migrate_granular_markings(
        migrated_od, standalone, local_key_to_id,
        observed_data_id, diagnostics,
    )

    if not allow_custom:
        # Validate every migrated object through the registered STIX 2.1
        # classes, surfacing custom/invalid content as the parser would.
        from .. import registry
        from ..exceptions import CustomContentError

        validated = {}
        for sco_id, sco_dict in standalone.items():
            cls = registry.class_for_type(
                sco_dict["type"], "2.1", "observables",
            )
            if cls is None:
                raise CustomContentError(
                    "Can't parse unknown observable type {!r}; use "
                    "allow_custom=True to migrate custom objects.".format(
                        sco_dict["type"],
                    ),
                )
            validated[sco_id] = cls(**sco_dict)
        standalone = validated

    return ObservedDataMigration(
        observed_data=migrated_od,
        objects=standalone,
        diagnostics=diagnostics,
        original=original,
    )


def migrate_bundle(bundle, allow_custom=True):
    """Migrate every STIX 2.0 observed-data object inside a bundle.

    Non-observed-data objects are passed through unchanged.  Each
    observed-data object is migrated independently: local labels never leak
    across observed-data objects, and SCOs with identical content converge on
    the same STIX ID via the deterministic-ID rules and are only included
    once.

    Args:
        bundle: A STIX bundle as a dictionary or parsed ``Bundle`` instance.
        allow_custom: Whether custom SCO content is permitted (see
            :func:`migrate_observed_data`).

    Returns:
        dict: A STIX 2.1 bundle dictionary containing the migrated
            observed-data objects, their standalone SCOs and the other
            objects from the input.  Diagnostics for individual migrations
            are available from :func:`migrate_observed_data`; this function
            only emits valid bundle content.

    Raises:
        UnresolvableReferenceError: If any observed-data object contains a
            local reference that cannot be resolved within its own scope.
    """
    original = bundle
    if hasattr(bundle, "_inner"):
        bundle = copy.deepcopy(bundle._inner)
    else:
        bundle = copy.deepcopy(bundle)

    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError(
            "migrate_bundle() expects a STIX bundle, got: {!r}".format(
                type(original),
            ),
        )

    emitted_sco_ids = set()
    bundle_objects = []

    for obj in bundle.get("objects", []):
        if isinstance(obj, dict) and obj.get("type") == "observed-data" \
                and "objects" in obj:
            migration = migrate_observed_data(
                obj, allow_custom=allow_custom,
            )

            for sco_id, sco in migration.objects.items():
                if sco_id not in emitted_sco_ids:
                    emitted_sco_ids.add(sco_id)
                    bundle_objects.append(sco)

            bundle_objects.append(migration.observed_data)
        else:
            bundle_objects.append(obj)

    return {
        "type": "bundle",
        "id": bundle.get("id", "bundle--{}".format(uuid.uuid4())),
        "objects": bundle_objects,
    }
