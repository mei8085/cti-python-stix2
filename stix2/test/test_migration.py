"""Tests for the STIX 2.0 -> 2.1 observed-data migration utilities."""

import copy
import uuid

import pytest

import stix2
from stix2.exceptions import UnresolvableReferenceError
from stix2.migration import (
    ObservedDataMigration, migrate_bundle, migrate_observed_data,
)

OBSERVED_DATA_ID = "observed-data--00000000-0000-4000-8000-000000000001"


def _observed_data(objects, **overrides):
    data = {
        "type": "observed-data",
        "id": OBSERVED_DATA_ID,
        "created": "2016-04-06T19:58:16.000Z",
        "modified": "2016-04-06T19:58:16.000Z",
        "first_observed": "2015-12-21T19:00:00Z",
        "last_observed": "2015-12-21T19:00:00Z",
        "number_observed": 50,
        "objects": objects,
    }
    data.update(overrides)
    return data


def test_basic_migration_produces_object_refs():
    data = _observed_data({"0": {"type": "file", "name": "foo.exe"}})

    result = migrate_observed_data(data)

    assert isinstance(result, ObservedDataMigration)
    od = result.observed_data
    assert od["type"] == "observed-data"
    assert od["spec_version"] == "2.1"
    assert "objects" not in od
    assert "object_refs" in od
    # Observation semantics are preserved exactly.
    assert od["number_observed"] == 50
    assert od["first_observed"] == "2015-12-21T19:00:00Z"
    assert od["last_observed"] == "2015-12-21T19:00:00Z"

    assert len(result.objects) == 1
    sco = next(iter(result.objects.values()))
    assert sco["type"] == "file"
    assert sco["name"] == "foo.exe"
    assert od["object_refs"] == [sco["id"]]
    # Original material is retained untouched for traceability.
    assert "objects" in result.original
    assert result.original is not od


def test_deterministic_id_matches_library():
    data = _observed_data({"0": {"type": "file", "name": "foo.exe"}})

    result = migrate_observed_data(data)
    sco_id = next(iter(result.objects))

    assert sco_id == stix2.v21.File(name="foo.exe").id


def test_migrated_output_is_valid_stix_21():
    data = _observed_data({
        "0": {"type": "file", "name": "foo.exe"},
        "1": {
            "type": "directory",
            "path": "/usr/home",
            "contains_refs": ["0"],
        },
    })

    result = migrate_observed_data(data)

    # Every migrated object must construct through the registered 2.1 classes.
    stix2.v21.ObservedData(**result.observed_data)
    for sco in result.objects.values():
        stix2.parse(sco)


def test_local_reference_is_rewritten_to_target_id():
    data = _observed_data({
        "0": {"type": "file", "name": "foo.exe"},
        "1": {
            "type": "directory",
            "path": "/usr/home",
            "contains_refs": ["0"],
        },
    })

    result = migrate_observed_data(data)
    by_type = {sco["type"]: sco for sco in result.objects.values()}

    assert by_type["directory"]["contains_refs"] == [by_type["file"]["id"]]
    # object_refs keeps the original declaration order.
    assert result.observed_data["object_refs"] == [
        by_type["file"]["id"],
        by_type["directory"]["id"],
    ]


def test_same_local_key_in_different_observations_stays_distinct():
    data_a = _observed_data(
        {"0": {"type": "ipv4-addr", "value": "1.2.3.4"}},
        id="observed-data--00000000-0000-4000-8000-000000000002",
    )
    data_b = _observed_data(
        {"0": {"type": "ipv4-addr", "value": "5.6.7.8"}},
        id="observed-data--00000000-0000-4000-8000-000000000003",
    )

    id_a = next(iter(migrate_observed_data(data_a).objects))
    id_b = next(iter(migrate_observed_data(data_b).objects))

    # The shared local label "0" must not collapse distinct objects.
    assert id_a != id_b


def test_identical_content_gets_consistent_identity():
    data_a = _observed_data(
        {"0": {"type": "ipv4-addr", "value": "9.9.9.9"}},
        id="observed-data--00000000-0000-4000-8000-000000000002",
    )
    data_b = _observed_data(
        {"0": {"type": "ipv4-addr", "value": "9.9.9.9"}},
        id="observed-data--00000000-0000-4000-8000-000000000003",
    )

    id_a = next(iter(migrate_observed_data(data_a).objects))
    id_b = next(iter(migrate_observed_data(data_b).objects))

    assert id_a == id_b
    assert id_a == stix2.v21.IPv4Address(value="9.9.9.9").id


def test_identical_content_within_one_observation_is_deduplicated():
    data = _observed_data({
        "0": {"type": "ipv4-addr", "value": "1.1.1.1"},
        "1": {"type": "ipv4-addr", "value": "1.1.1.1"},
    })

    result = migrate_observed_data(data)

    assert len(result.objects) == 1
    refs = result.observed_data["object_refs"]
    assert refs[0] == refs[1]


def test_ref_based_deterministic_id_matches_library():
    data = _observed_data({
        "0": {"type": "ipv4-addr", "value": "198.51.100.3"},
        "1": {"type": "ipv4-addr", "value": "192.0.2.5"},
        "2": {
            "type": "network-traffic",
            "src_ref": "0",
            "dst_ref": "1",
            "protocols": ["tcp"],
        },
    })

    result = migrate_observed_data(data)
    nt = next(
        sco for sco in result.objects.values()
        if sco["type"] == "network-traffic"
    )
    src = result.objects[nt["src_ref"]]
    dst = result.objects[nt["dst_ref"]]

    expected = stix2.v21.NetworkTraffic(
        src_ref=src["id"], dst_ref=dst["id"], protocols=["tcp"],
    )
    assert nt["id"] == expected.id
    assert src["value"] == "198.51.100.3"
    assert dst["value"] == "192.0.2.5"


def test_unresolvable_reference_raises_with_diagnostics():
    data = _observed_data({
        "0": {"type": "file", "name": "foo.exe"},
        "1": {
            "type": "directory",
            "path": "/usr/home",
            "contains_refs": ["9"],
        },
    })

    with pytest.raises(UnresolvableReferenceError) as excinfo:
        migrate_observed_data(data)

    err = excinfo.value
    assert err.ref == "9"
    assert err.prop_name == "contains_refs"
    assert err.source_type == "directory"
    assert err.observed_data_id == OBSERVED_DATA_ID
    assert err.valid_keys == ["0", "1"]
    # The message names both the bad label and the available evidence.
    assert "'9'" in str(err)
    assert "contains_refs" in str(err)


def test_unresolvable_reference_in_extension_raises():
    data = _observed_data({
        "0": {
            "type": "file",
            "name": "foo.zip",
            "extensions": {
                "archive-ext": {"contains_refs": ["7"]},
            },
        },
    })

    with pytest.raises(UnresolvableReferenceError) as excinfo:
        migrate_observed_data(data)

    assert excinfo.value.ref == "7"
    assert excinfo.value.prop_name == "contains_refs"


def test_extension_reference_is_rewritten():
    data = _observed_data({
        "0": {"type": "file", "hashes": {"SHA-256": "a" * 64}},
        "1": {
            "type": "file",
            "name": "foo.zip",
            "extensions": {
                "archive-ext": {"contains_refs": ["0"], "version": "5.0"},
            },
        },
    })

    result = migrate_observed_data(data)
    archive = next(
        sco for sco in result.objects.values() if sco.get("name") == "foo.zip"
    )
    inner = next(
        sco for sco in result.objects.values() if "hashes" in sco
    )

    assert archive["extensions"]["archive-ext"]["contains_refs"] == \
        [inner["id"]]


def test_v20_to_v21_property_renames():
    data = _observed_data({
        "0": {
            "type": "file",
            "name": "a.bin",
            "created": "2016-01-01T00:00:00Z",
            "modified": "2016-01-02T00:00:00Z",
            "accessed": "2016-01-03T00:00:00Z",
        },
        "1": {
            "type": "process",
            "pid": 123,
            "created": "2016-01-01T00:00:00Z",
            "binary_ref": "0",
        },
    })

    result = migrate_observed_data(data)
    file_obj = next(s for s in result.objects.values() if s["type"] == "file")
    process = next(
        s for s in result.objects.values() if s["type"] == "process"
    )

    assert file_obj["ctime"] == "2016-01-01T00:00:00Z"
    assert file_obj["mtime"] == "2016-01-02T00:00:00Z"
    assert file_obj["atime"] == "2016-01-03T00:00:00Z"
    assert not {"created", "modified", "accessed"} & set(file_obj)

    assert process["created_time"] == "2016-01-01T00:00:00Z"
    assert process["image_ref"] == file_obj["id"]
    assert "binary_ref" not in process

    # Both validate as STIX 2.1 objects.
    stix2.v21.File(**file_obj)
    stix2.v21.Process(**process)


def test_removed_properties_are_diagnosed_not_silently_dropped():
    data = _observed_data({
        "0": {
            "type": "file",
            "name": "secret.doc",
            "is_encrypted": True,
            "encryption_algorithm": "AES",
            "decryption_key": "hunter2",
        },
    })

    result = migrate_observed_data(data)
    file_obj = next(iter(result.objects.values()))

    assert "is_encrypted" not in file_obj
    assert "encryption_algorithm" not in file_obj
    assert "decryption_key" not in file_obj
    joined = " ".join(result.diagnostics)
    assert "is_encrypted" in joined
    assert "encryption_algorithm" in joined
    assert "decryption_key" in joined
    # Original evidence still holds the dropped values.
    assert result.original["objects"]["0"]["decryption_key"] == "hunter2"


def test_no_id_contributing_properties_gets_random_id_and_diagnostic():
    # A process has an empty ID-contributing property list in STIX 2.1.
    data = _observed_data({"0": {"type": "process", "pid": 7}})

    result = migrate_observed_data(data)
    proc = next(iter(result.objects.values()))

    uuid_part = proc["id"].split("--", 1)[1]
    assert uuid.UUID(uuid_part).version == 4
    assert any("UUIDv4" in note for note in result.diagnostics)


def test_input_is_not_mutated():
    data = _observed_data({
        "0": {"type": "file", "name": "foo.exe"},
        "1": {
            "type": "directory",
            "path": "/usr/home",
            "contains_refs": ["0"],
        },
    })
    snapshot = copy.deepcopy(data)

    migrate_observed_data(data)

    assert data == snapshot


def test_accepts_parsed_v20_object():
    parsed = stix2.v20.ObservedData(
        first_observed="2015-12-21T19:00:00Z",
        last_observed="2015-12-21T19:00:00Z",
        number_observed=1,
        objects={"0": {"type": "file", "name": "x.exe"}},
    )

    result = migrate_observed_data(parsed)

    assert result.original is parsed
    assert "objects" in parsed  # source untouched
    assert "objects" not in result.observed_data
    stix2.v21.ObservedData(**result.observed_data)


def test_rejects_non_observed_data():
    with pytest.raises(ValueError):
        migrate_observed_data({"type": "indicator"})


def test_rejects_already_migrated_object_refs():
    data = _observed_data({"0": {"type": "file", "name": "foo.exe"}})
    del data["objects"]
    data["object_refs"] = ["file--00000000-0000-4000-8000-0000000000aa"]

    with pytest.raises(ValueError):
        migrate_observed_data(data)


def test_allow_custom_false_rejects_unknown_type():
    data = _observed_data({"0": {"type": "x-thing", "foo": "bar"}})

    # Custom content migrates by default ...
    default_result = migrate_observed_data(data)
    assert next(iter(default_result.objects.values()))["type"] == "x-thing"

    # ... but strict mode surfaces it through the registered classes.
    with pytest.raises(stix2.exceptions.CustomContentError):
        migrate_observed_data(data, allow_custom=False)


def test_bundle_migration():
    bundle = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000010",
        "objects": [
            {
                "type": "identity",
                "id": "identity--00000000-0000-4000-8000-000000000011",
                "name": "Source",
                "identity_class": "organization",
            },
            _observed_data(
                {"0": {"type": "url", "value": "https://example.com"}},
                id="observed-data--00000000-0000-4000-8000-000000000020",
            ),
            _observed_data(
                {
                    "0": {"type": "url", "value": "https://example.com"},
                    "1": {"type": "url", "value": "https://other.example"},
                },
                id="observed-data--00000000-0000-4000-8000-000000000021",
            ),
        ],
    }

    migrated = migrate_bundle(bundle)

    assert migrated["type"] == "bundle"
    assert migrated["id"] == bundle["id"]

    all_ids = {obj["id"] for obj in migrated["objects"]}
    observed = [
        o for o in migrated["objects"] if o["type"] == "observed-data"
    ]
    urls = [o for o in migrated["objects"] if o["type"] == "url"]

    assert len(observed) == 2
    # The shared URL appears once; the distinct URL appears once -> two SCOs.
    assert len(urls) == 2
    # Every object_ref resolves to an object present in the bundle.
    for od in observed:
        assert "objects" not in od
        assert od["spec_version"] == "2.1"
        for ref in od["object_refs"]:
            assert ref in all_ids

    # The whole result parses as a valid STIX 2.1 bundle.
    stix2.parse(migrated, allow_custom=True)


def test_bundle_migration_failure_does_not_partially_emit():
    bundle = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000010",
        "objects": [
            _observed_data({
                "0": {"type": "file", "name": "ok.exe"},
                "1": {
                    "type": "directory",
                    "path": "/x",
                    "contains_refs": ["404"],
                },
            }),
        ],
    }

    with pytest.raises(UnresolvableReferenceError):
        migrate_bundle(bundle)


def test_bundle_requires_bundle_type():
    with pytest.raises(ValueError):
        migrate_bundle({"type": "indicator"})


def test_network_traffic_encapsulated_by_ref_rename():
    data = _observed_data({
        "0": {"type": "ipv4-addr", "value": "10.0.0.1"},
        "1": {
            "type": "network-traffic",
            "protocols": ["udp"],
            "src_ref": "0",
        },
        "2": {
            "type": "network-traffic",
            "protocols": ["udp"],
            "dst_ref": "0",
            "encapsulates_by_ref": "1",
        },
    })

    result = migrate_observed_data(data)
    outer = next(
        s for s in result.objects.values()
        if s["type"] == "network-traffic" and "dst_ref" in s
    )
    inner = result.objects[outer["encapsulated_by_ref"]]

    assert "encapsulates_by_ref" not in outer
    assert inner["src_ref"] == result.objects[
        next(k for k, v in result.objects.items()
             if v.get("value") == "10.0.0.1")
    ]["id"]
    stix2.v21.NetworkTraffic(**outer)


def test_reference_cycle_keeps_distinct_objects_and_resolvable_refs():
    # Two network-traffic objects that reference one another.  The migration
    # must never produce a dangling STIX ID or conflate the two objects.
    data = _observed_data({
        "0": {"type": "ipv4-addr", "value": "10.0.0.1"},
        "1": {
            "type": "network-traffic",
            "protocols": ["tcp"],
            "src_ref": "0",
            "encapsulates_refs": ["2"],
        },
        "2": {
            "type": "network-traffic",
            "protocols": ["tcp"],
            "src_ref": "0",
            "encapsulates_by_ref": "1",
        },
    })

    result = migrate_observed_data(data)
    all_ids = set(result.objects)

    # Every rewritten reference points at an object in the result.
    for sco in result.objects.values():
        for prop_name, value in sco.items():
            if prop_name.endswith("_ref") and isinstance(value, str):
                assert value in all_ids
            elif prop_name.endswith("_refs") and isinstance(value, list):
                for ref in value:
                    assert ref in all_ids

    nt_ids = [
        sco["id"] for sco in result.objects.values()
        if sco["type"] == "network-traffic"
    ]
    assert len(nt_ids) == 2
    assert nt_ids[0] != nt_ids[1]


def test_collision_fallback_keeps_incoming_reference_consistent():
    # Two files share the same deterministic ID input (name) but differ in
    # another property (size).  A directory references the second one via a
    # local label; after the collision fallback its rewritten reference must
    # point at that object's *new* ID, not at the first object's ID.
    data = _observed_data({
        "0": {"type": "file", "name": "same.txt", "size": 100},
        "1": {"type": "file", "name": "same.txt", "size": 200},
        "2": {
            "type": "directory",
            "path": "/d",
            "contains_refs": ["1"],
        },
    })

    result = migrate_observed_data(data)
    files = [s for s in result.objects.values() if s["type"] == "file"]
    directory = next(
        s for s in result.objects.values() if s["type"] == "directory"
    )

    assert len(files) == 2
    file_ids = {f["id"] for f in files}
    assert len(file_ids) == 2  # the collision was split into two IDs

    target = next(f for f in files if f["size"] == 200)
    # The directory's reference resolves to the size-200 file specifically.
    assert directory["contains_refs"] == [target["id"]]
    assert target["id"] in file_ids


MARKING_ID = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"


def test_granular_markings_are_relocated_to_standalone_scos():
    data = _observed_data({
        "0": {"type": "file", "name": "secret.txt", "size": 10},
        "1": {"type": "url", "value": "https://example.com"},
    })
    data["granular_markings"] = [
        {"marking_ref": MARKING_ID,
         "selectors": ["objects.0.name", "objects.1"]},
        {"marking_ref": MARKING_ID,
         "selectors": ["first_observed"]},
    ]

    result = migrate_observed_data(data)
    file_obj = next(
        s for s in result.objects.values() if s["type"] == "file"
    )
    url_obj = next(
        s for s in result.objects.values() if s["type"] == "url"
    )

    # Property-level selector becomes an SCO-relative granular marking.
    assert file_obj["granular_markings"] == [
        {"marking_ref": MARKING_ID, "selectors": ["name"]},
    ]
    # Whole-object selector becomes an object_marking_ref.
    assert url_obj["object_marking_refs"] == [MARKING_ID]
    assert "granular_markings" not in url_obj
    # Observed-data-level selectors stay on the observed-data object.
    assert result.observed_data["granular_markings"] == [
        {"marking_ref": MARKING_ID, "selectors": ["first_observed"]},
    ]

    # Everything validates as STIX 2.1.
    for sco in result.objects.values():
        stix2.parse(sco)
    stix2.v21.ObservedData(**result.observed_data)


def test_granular_marking_unknown_local_key_raises():
    data = _observed_data({
        "0": {"type": "file", "name": "secret.txt"},
    })
    data["granular_markings"] = [
        {"marking_ref": MARKING_ID, "selectors": ["objects.9.name"]},
    ]

    with pytest.raises(UnresolvableReferenceError) as excinfo:
        migrate_observed_data(data)

    assert excinfo.value.ref == "9"
    assert excinfo.value.prop_name == "granular_markings.selectors"


def test_granular_marking_on_deduplicated_objects_lands_on_canonical_sco():
    # Two identical IP objects collapse to one SCO.  A whole-object marking on
    # either local key must land on that single canonical SCO.
    data = _observed_data({
        "0": {"type": "ipv4-addr", "value": "1.1.1.1"},
        "1": {"type": "ipv4-addr", "value": "1.1.1.1"},
    })
    data["granular_markings"] = [
        {"marking_ref": MARKING_ID, "selectors": ["objects.0", "objects.1"]},
    ]

    result = migrate_observed_data(data)

    assert len(result.objects) == 1
    sco = next(iter(result.objects.values()))
    assert sco["object_marking_refs"] == [MARKING_ID]
    assert "granular_markings" not in sco
    assert "granular_markings" not in result.observed_data
