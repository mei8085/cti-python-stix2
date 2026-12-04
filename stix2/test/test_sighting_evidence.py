"""Tests for the Sighting offline evidence view.

These tests pin down the analyst-facing invariants of
:func:`stix2.sighting_evidence.build_sighting_evidence_view`:

* a Sighting report, its aggregate ``count`` claim, and the observation
  materials actually attached are three distinct things;
* an aggregate/summary statement is never expanded into per-observation
  records;
* references missing from the offline source are reported explicitly as
  insufficient evidence (never dropped or fabricated);
* the meaning/value of ``count`` is independent of reference resolution;
* every output node is traceable to the original Sighting;
* the projection is read-only: stored objects and existing query results are
  never rewritten.
"""

import datetime as dt
import json
import warnings

import pytest

import stix2
from stix2 import evidence as evidence_alias_module
from stix2 import sighting_view as sighting_view_alias_module
from stix2.sighting_evidence import (
    EVIDENCE_INSUFFICIENT, EVIDENCE_PARTIAL, EVIDENCE_SUFFICIENT,
    STATUS_MISSING, STATUS_RESOLVED, SightingEvidenceView,
    build_sighting_evidence_view, build_view_for_sighting_id,
)

# Fixed, recognizable identifiers and timestamps.
REPORT_ID = "sighting--bfbc19db-ec35-4e45-beed-f8bde2a772fb"
CREATOR_ID = "identity--311b2d2d-f010-4473-83ec-1edf84858f4c"
ORG_ID = "identity--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
LOCATION_ID = "location--a6e9345f-5a15-4c29-8bb3-7dcc5d168d64"
INDICATOR_ID = "indicator--a740531e-63ff-4e49-a9e1-a0a3eed0e3e7"
FILE_SCO_ID = "file--3974613c-1980-5209-8f08-17920a04da04"
OD_1_ID = "observed-data--b67d30ff-02ac-498a-92f9-32f845f448cf"
OD_2_ID = "observed-data--c1d2fae5-7271-400c-b81d-931a4caf20b9"
OD_MISSING_ID = "observed-data--00000000-0000-4000-8000-0000000000aa"
LOCATION_MISSING_ID = "location--00000000-0000-4000-8000-0000000000bb"
CREATOR_MISSING_ID = "identity--00000000-0000-4000-8000-0000000000cc"

T0 = dt.datetime(2016, 4, 6, 20, 0, 0, tzinfo=dt.timezone.utc)
T1 = dt.datetime(2016, 4, 6, 20, 3, 0, tzinfo=dt.timezone.utc)
T2 = dt.datetime(2016, 4, 6, 20, 6, 0, tzinfo=dt.timezone.utc)
T3 = dt.datetime(2016, 4, 6, 20, 9, 0, tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------------------
# Fixtures / local intelligence material
# ---------------------------------------------------------------------------

@pytest.fixture
def creator():
    return stix2.v21.Identity(
        id=CREATOR_ID,
        created=T0,
        modified=T0,
        name="Financial Sector CERT",
        identity_class="organization",
    )


@pytest.fixture
def org():
    return stix2.v21.Identity(
        id=ORG_ID,
        created=T0,
        modified=T0,
        name="Bank of Example SOC",
        identity_class="organization",
    )


@pytest.fixture
def location():
    return stix2.v21.Location(
        id=LOCATION_ID,
        created=T0,
        modified=T0,
        name="Frankfurt am Main",
        country="DE",
        region="western-europe",
    )


@pytest.fixture
def indicator():
    return stix2.v21.Indicator(
        id=INDICATOR_ID,
        created=T0,
        modified=T0,
        indicator_types=["malicious-activity"],
        pattern_type="stix",
        pattern="[file:name = 'evil.exe']",
        valid_from="2016-01-01T00:00:00Z",
        valid_until="2016-12-31T23:59:59Z",
    )


@pytest.fixture
def file_sco():
    return stix2.v21.File(id=FILE_SCO_ID, name="evil.exe")


@pytest.fixture
def observed_data_1(creator, file_sco):
    return stix2.v21.ObservedData(
        id=OD_1_ID,
        created=T1,
        modified=T1,
        first_observed=T0,
        last_observed=T1,
        number_observed=2,
        object_refs=[file_sco.id],
        created_by_ref=creator.id,
        external_references=[
            {"source_name": "CERT-Advisory", "url": "https://cert.example/r1"},
        ],
    )


@pytest.fixture
def observed_data_2():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return stix2.v21.ObservedData(
            id=OD_2_ID,
            created=T2,
            modified=T2,
            first_observed=T2,
            last_observed=T3,
            number_observed=5,
            objects={"0": {"type": "windows-registry-key", "key": "HKLM\\Example"}},
            external_references=[
                {"source_name": "IR-Platform", "external_id": "OBS-9"},
            ],
        )


def make_sighting(**overrides):
    """Build the canonical sighting report with a claimed count of 9."""
    kwargs = dict(
        id=REPORT_ID,
        created=T2,
        modified=T3,
        sighting_of_ref=INDICATOR_ID,
        first_seen=T0,
        last_seen=T3,
        count=9,
        summary=False,
        created_by_ref=CREATOR_ID,
        description="Analyst review of phishing indicator across two sites.",
        external_references=[
            {"source_name": "IR-Platform", "external_id": "RPT-42"},
        ],
        observed_data_refs=[OD_1_ID, OD_2_ID],
        where_sighted_refs=[CREATOR_ID, ORG_ID, LOCATION_ID],
    )
    kwargs.update(overrides)
    return stix2.v21.Sighting(**kwargs)


@pytest.fixture
def sighting():
    return make_sighting()


@pytest.fixture
def full_store(creator, org, location, indicator, file_sco,
               observed_data_1, observed_data_2):
    return stix2.MemoryStore([
        creator, org, location, indicator, file_sco,
        observed_data_1, observed_data_2,
    ])


# ---------------------------------------------------------------------------
# Happy path / structure
# ---------------------------------------------------------------------------

def test_view_is_a_traceable_dict_projection(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)

    assert isinstance(view, SightingEvidenceView)
    assert view["view_type"] == "sighting-evidence-view"
    assert view["report_id"] == REPORT_ID
    assert view.sighting_id == REPORT_ID  # attribute access

    report = view["report"]
    assert report["id"] == REPORT_ID
    assert report["type"] == "sighting"
    assert report["claimed_count"] == 9
    assert report["count"] == 9
    assert report["summary"] is False
    # The full original report is embedded for traceability.
    assert report["object"]["id"] == REPORT_ID
    assert report["object"]["count"] == 9


def test_full_evidence_is_sufficient(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)

    assert view["evidence_status"] == EVIDENCE_SUFFICIENT
    assert view.evidence_sufficient is True
    summary = view["evidence_summary"]
    assert summary["requested_ref_count"] == 2
    assert summary["resolved_count"] == 2
    assert summary["missing_count"] == 0
    assert summary["missing_refs"] == []
    assert summary["reasons"] == ["all_observation_materials_resolved"]


def test_sighted_object_linked_with_time_and_source(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)
    node = view["sighted_object"]

    assert node["ref"] == INDICATOR_ID
    assert node["link_field"] == "sighting_of_ref"
    assert node["role"] == "sighted_object"
    assert node["status"] == STATUS_RESOLVED
    assert node["type"] == "indicator"
    assert node["report_id"] == REPORT_ID
    assert node["object"]["pattern"] == "[file:name = 'evil.exe']"
    # Indicator-specific validity window is preserved as the node range.
    # The exact canonical rendering matches the object's own serialization.
    assert node["time_range"]["basis"] == ["valid_from", "valid_until"]
    assert node["time_range"]["start"] == node["object"]["valid_from"]
    assert node["time_range"]["end"] == node["object"]["valid_until"]
    assert node["time_range"]["start"] == "2016-01-01T00:00:00Z"
    assert node["time_range"]["end"] == "2016-12-31T23:59:59Z"


def test_where_sighted_split_into_locations_and_organizations(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)

    assert [n["ref"] for n in view["where_sighted"]] == [
        CREATOR_ID, ORG_ID, LOCATION_ID,
    ]
    assert [n["ref"] for n in view["locations"]] == [LOCATION_ID]
    assert [n["ref"] for n in view["organizations"]] == [CREATOR_ID, ORG_ID]

    location_node = view["locations"][0]
    assert location_node["where_kind"] == "location"
    assert location_node["name"] == "Frankfurt am Main"
    assert location_node["object"]["country"] == "DE"

    org_node = view["organizations"][1]
    assert org_node["where_kind"] == "organization"
    assert org_node["name"] == "Bank of Example SOC"
    assert org_node["source"]["creator"] is None  # org has no created_by_ref


def test_evidence_nodes_carry_material_time_ranges_and_sources(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)
    od1, od2 = view["evidence"]

    assert od1["ref"] == OD_1_ID
    assert od1["link_field"] == "observed_data_refs"
    assert od1["time_range"]["basis"] == ["first_observed", "last_observed"]
    assert od1["time_range"]["start"] == od1["object"]["first_observed"]
    assert od1["time_range"]["end"] == od1["object"]["last_observed"]
    assert od1["time_range"]["start"] == "2016-04-06T20:00:00Z"
    assert od1["time_range"]["end"] == "2016-04-06T20:03:00Z"
    assert od1["observation"]["first_observed"] == "2016-04-06T20:00:00Z"
    assert od1["observation"]["last_observed"] == "2016-04-06T20:03:00Z"
    # The material's own aggregate count is preserved verbatim.
    assert od1["observation"]["number_observed"] == 2
    # Source of the material: creator identity resolved + external refs.
    assert od1["source"]["created_by_ref"] == CREATOR_ID
    assert od1["source"]["creator"]["name"] == "Financial Sector CERT"
    assert od1["source"]["creator_status"] == STATUS_RESOLVED
    assert od1["source"]["external_references"][0]["source_name"] == "CERT-Advisory"
    # object_refs SCO target is summarized and resolved.
    assert od1["contained_objects"][0]["ref"] == FILE_SCO_ID
    assert od1["contained_objects"][0]["status"] == STATUS_RESOLVED
    assert od1["contained_objects"][0]["type"] == "file"

    assert od2["observation"]["number_observed"] == 5
    assert od2["source"]["external_references"][0]["external_id"] == "OBS-9"
    # Deprecated inline objects map is projected, not lost.
    assert len(od2["embedded_observables"]) == 1
    assert od2["embedded_observables"][0]["type"] == "windows-registry-key"
    assert od2["embedded_observables"][0]["object"]["key"] == "HKLM\\Example"

    # The material-level claim total is kept separate from the report count.
    assert view["evidence_summary"]["material_observation_total"] == 7


def test_report_time_range_and_sources_preserved(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)
    report = view["report"]

    assert report["first_seen"] == report["object"]["first_seen"]
    assert report["last_seen"] == report["object"]["last_seen"]
    assert report["first_seen"] == "2016-04-06T20:00:00Z"
    assert report["last_seen"] == "2016-04-06T20:09:00Z"
    assert report["time_range"]["basis"] == ["first_seen", "last_seen"]
    assert report["source"]["creator"]["name"] == "Financial Sector CERT"
    assert report["external_references"][0]["external_id"] == "RPT-42"


# ---------------------------------------------------------------------------
# The central invariants from the task statement
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("source_kind", ["full", "empty", "partial"])
def test_reported_count_never_changes_with_resolution(
        sighting, full_store, source_kind):
    if source_kind == "full":
        source = full_store
    elif source_kind == "empty":
        source = stix2.MemoryStore()
    else:
        # Only the sighted indicator exists; nothing else resolves.
        source = stix2.MemoryStore([stix2.v21.Indicator(
            id=INDICATOR_ID, created=T0, modified=T0,
            indicator_types=["malicious-activity"], pattern_type="stix",
            pattern="[file:name = 'x']",
        )])

    view = build_sighting_evidence_view(sighting, source)

    # The report's claimed quantity is exactly what the report states.
    assert view["reported_count"] == 9
    assert view["claimed_count"] == 9
    assert view["count"] == 9
    assert view["report"]["claimed_count"] == 9
    semantics = view["count_semantics"]
    assert semantics["value"] == 9
    assert semantics["changes_with_reference_resolution"] is False
    assert semantics["expanded_into_individual_observations"] is False

    # Evidence entries are 1:1 with attached refs -- never 9 records.
    assert len(view["evidence"]) == 2
    assert [n["ref"] for n in view["evidence"]] == [OD_1_ID, OD_2_ID]

    if source_kind == "empty":
        assert view["evidence_status"] == EVIDENCE_INSUFFICIENT
        assert view["evidence_summary"]["resolved_count"] == 0
    elif source_kind == "partial":
        assert view["evidence_status"] == EVIDENCE_INSUFFICIENT
        assert view["evidence_summary"]["resolved_count"] == 0


def test_count_zero_is_preserved_not_treated_as_missing(sighting, full_store):
    sighting_with_zero = make_sighting(count=0, observed_data_refs=[])
    view = build_sighting_evidence_view(sighting_with_zero, full_store)
    assert view["reported_count"] == 0
    assert view["count_semantics"]["value"] == 0
    # No materials attached -> insufficient evidence, but the zero claim is
    # still the report's claim and is not converted to None.
    assert view["evidence_status"] == EVIDENCE_INSUFFICIENT


def test_summary_aggregate_is_not_expanded_into_observations(full_store):
    # A summary Sighting aggregates many raw sightings into one statement.
    summary = make_sighting(
        id="sighting--11111111-1111-4111-8111-111111111111",
        count=137,
        summary=True,
        first_seen="2016-04-01T00:00:00Z",
        last_seen="2016-04-06T20:09:00Z",
        observed_data_refs=[],
        where_sighted_refs=[LOCATION_ID],
    )
    view = build_sighting_evidence_view(summary, full_store)

    assert view["report"]["summary"] is True
    assert view["reported_count"] == 137
    assert view["evidence"] == []
    assert len(view["evidence"]) == 0
    # No per-occurrence records are synthesized from the aggregate count.
    assert view["count_semantics"]["expanded_into_individual_observations"] is False
    assert view["evidence_summary"]["requested_ref_count"] == 0
    assert view["evidence_status"] == EVIDENCE_INSUFFICIENT
    assert "no_observed_data_refs" in view["evidence_summary"]["reasons"]
    assert view["evidence_sufficient"] is False
    # The one where-sighted location is still linked and traceable.
    assert view["locations"][0]["ref"] == LOCATION_ID
    assert view["locations"][0]["report_id"] == summary["id"]


def test_missing_materials_are_explicit_insufficient(sighting):
    # No offline source at all: the view must still work and must flag gaps.
    view = build_sighting_evidence_view(sighting)

    assert view["evidence_status"] == EVIDENCE_INSUFFICIENT
    assert view["evidence_sufficient"] is False
    summary = view["evidence_summary"]
    assert summary["resolved_count"] == 0
    assert summary["missing_count"] == 2
    assert set(summary["missing_refs"]) == {OD_1_ID, OD_2_ID}
    assert "all_observation_materials_missing" in summary["reasons"]

    for node in view["evidence"]:
        assert node["status"] == STATUS_MISSING
        assert node["resolved"] is False
        assert node["evidence_available"] is False
        assert node["object"] is None
        assert node["time_range"] is None
        assert node["warnings"][0]["code"] == "referenced_object_missing"
        assert node["warnings"][0]["report_id"] == REPORT_ID

    # The sighted object and places are missing too, and surfaced in
    # missing_links with their link fields.
    missing_link_refs = {m["ref"] for m in view["missing_links"]}
    assert INDICATOR_ID in missing_link_refs
    assert CREATOR_ID in missing_link_refs
    assert ORG_ID in missing_link_refs
    assert LOCATION_ID in missing_link_refs


def test_partial_resolution_marks_partial_and_lists_gaps(sighting, full_store):
    partial_sighting = make_sighting(
        observed_data_refs=[OD_1_ID, OD_MISSING_ID],
        where_sighted_refs=[LOCATION_ID, LOCATION_MISSING_ID],
    )
    view = build_sighting_evidence_view(partial_sighting, full_store)

    assert view["evidence_status"] == EVIDENCE_PARTIAL
    assert view["evidence_sufficient"] is False
    summary = view["evidence_summary"]
    assert summary["resolved_count"] == 1
    assert summary["missing_count"] == 1
    assert summary["missing_refs"] == [OD_MISSING_ID]
    assert "some_observation_materials_missing" in summary["reasons"]

    missing_evidence = view["missing_evidence"]
    assert len(missing_evidence) == 1
    assert missing_evidence[0]["ref"] == OD_MISSING_ID
    assert missing_evidence[0]["report_id"] == REPORT_ID

    where_status = {n["ref"]: n["status"] for n in view["where_sighted"]}
    assert where_status[LOCATION_ID] == STATUS_RESOLVED
    assert where_status[LOCATION_MISSING_ID] == STATUS_MISSING

    # Count claim is unaffected by the partial resolution.
    assert view["reported_count"] == 9


def test_missing_creator_is_flagged_but_view_still_builds(full_store):
    sighting = make_sighting(created_by_ref=CREATOR_MISSING_ID)
    view = build_sighting_evidence_view(sighting, full_store)
    source = view["report"]["source"]
    assert source["created_by_ref"] == CREATOR_MISSING_ID
    assert source["creator"] is None
    assert source["creator_status"] == STATUS_MISSING
    # The evidence verdict is driven by observation materials, not the
    # creator lookup; all OD refs resolve here.
    assert view["evidence_status"] == EVIDENCE_SUFFICIENT


# ---------------------------------------------------------------------------
# Traceability / serialization / input adapters
# ---------------------------------------------------------------------------

def test_every_node_is_traceable_to_original_report(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)
    assert view["traceability"]["report_id"] == REPORT_ID
    assert view["traceability"]["mutation_performed"] is False
    assert view["traceability"]["output_kind"] == "read-only-offline-projection"

    for node in [view["sighted_object"], *view["where_sighted"], *view["evidence"]]:
        assert node["report_id"] == REPORT_ID
        assert node["trace"]["report_id"] == REPORT_ID
        assert node["trace"]["link_field"] == node["link_field"]


def test_view_is_json_serializable_plain_data(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store)
    plain = view.to_dict()
    # to_dict returns plain builtins (no STIX objects / datetimes).
    encoded = json.dumps(plain, ensure_ascii=False)
    decoded = json.loads(encoded)
    assert decoded["report_id"] == REPORT_ID
    assert decoded["reported_count"] == 9
    assert decoded["evidence"][0]["observation"]["number_observed"] == 2

    # The view itself also serializes directly.
    direct = json.loads(view.to_json())
    assert direct["evidence_status"] == EVIDENCE_SUFFICIENT
    assert isinstance(plain["evidence"][0], dict)


def test_resolver_accepts_bundle_list_mapping_and_callable(
        sighting, creator, org, location, indicator, file_sco,
        observed_data_1, observed_data_2):
    objects = [
        creator, org, location, indicator, file_sco,
        observed_data_1, observed_data_2,
    ]
    bundle = stix2.Bundle(objects)
    bundle_dict = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [json.loads(obj.serialize()) for obj in objects],
    }
    id_map = {obj["id"]: obj for obj in objects}

    def callable_resolver(ref_id):
        return id_map.get(ref_id)

    sources = [
        stix2.MemoryStore(objects),
        bundle,
        bundle_dict,
        objects,
        id_map,
        callable_resolver,
        None,  # explicit empty resolver path
    ]
    expected_statuses = [
        EVIDENCE_SUFFICIENT, EVIDENCE_SUFFICIENT, EVIDENCE_SUFFICIENT,
        EVIDENCE_SUFFICIENT, EVIDENCE_SUFFICIENT, EVIDENCE_SUFFICIENT,
        EVIDENCE_INSUFFICIENT,
    ]
    for source, expected in zip(sources, expected_statuses):
        view = build_sighting_evidence_view(sighting, source)
        assert view["evidence_status"] == expected, type(source)
        assert view["reported_count"] == 9


def test_explicit_resolver_takes_precedence(sighting, full_store):
    calls = []

    def resolver(ref_id):
        calls.append(ref_id)
        return full_store.get(ref_id)

    view = build_sighting_evidence_view(sighting, source="ignored", resolver=resolver)
    assert view["evidence_status"] == EVIDENCE_SUFFICIENT
    assert REPORT_ID not in calls  # sighting is passed directly, not resolved


def test_sighting_id_can_be_passed_with_store(full_store, sighting):
    full_store.add(sighting)
    view = build_view_for_sighting_id(REPORT_ID, full_store)
    assert isinstance(view, SightingEvidenceView)
    assert view["report_id"] == REPORT_ID
    assert view["evidence_status"] == EVIDENCE_SUFFICIENT

    with pytest.raises(KeyError):
        build_view_for_sighting_id("sighting--deadbeef-dead-4ead-8000-deadbeefdead", full_store)


def test_raw_dict_and_json_string_inputs(full_store):
    sighting = make_sighting()
    raw = dict(sighting)  # plain mapping view of the STIX object
    view_from_dict = build_sighting_evidence_view(raw, full_store)
    assert view_from_dict["report_id"] == REPORT_ID
    assert view_from_dict["evidence_status"] == EVIDENCE_SUFFICIENT

    json_text = sighting.serialize()
    view_from_json = build_sighting_evidence_view(json_text, full_store)
    assert view_from_json["reported_count"] == 9
    assert view_from_json["evidence_status"] == EVIDENCE_SUFFICIENT


def test_sighting_method_and_package_aliases(sighting, full_store):
    view = sighting.evidence_view(full_store)
    assert view["report_id"] == REPORT_ID
    assert stix2.build_sighting_evidence_view is build_sighting_evidence_view
    assert stix2.SightingEvidenceView is SightingEvidenceView
    assert stix2.sighting_evidence.build_sighting_evidence_view is build_sighting_evidence_view

    assert sighting_view_alias_module.build_sighting_evidence_view is \
        build_sighting_evidence_view
    assert evidence_alias_module.SightingEvidenceView is SightingEvidenceView
    # Alias class is the same projection type.
    assert stix2.SightingEvidence is SightingEvidenceView


def test_include_objects_false_keeps_links_but_drops_payloads(sighting, full_store):
    view = build_sighting_evidence_view(sighting, full_store, include_objects=False)
    node = view["evidence"][0]
    assert node["status"] == STATUS_RESOLVED
    assert node["object"] is None
    # Key metadata and time/source projections remain available.
    assert node["type"] == "observed-data"
    assert node["observation"]["number_observed"] == 2


# ---------------------------------------------------------------------------
# Read-only guarantee
# ---------------------------------------------------------------------------

def test_projection_does_not_mutate_store_or_queries(sighting, full_store):
    def snapshot(store):
        return {
            obj_id: store.get(obj_id).serialize(sort_keys=True)
            for obj_id in [
                CREATOR_ID, ORG_ID, LOCATION_ID, INDICATOR_ID, FILE_SCO_ID,
                OD_1_ID, OD_2_ID, REPORT_ID,
            ]
            if store.get(obj_id) is not None
        }

    sighting_serialized_before = sighting.serialize(sort_keys=True)
    snapshot_before = snapshot(full_store)
    query_before = sorted(
        obj["id"] for obj in full_store.query()
    )

    view = build_sighting_evidence_view(sighting, full_store)
    # Exercise every access path that could conceivably touch the source.
    _ = view.to_dict()
    _ = view.to_json()
    for node in [view["sighted_object"], *view["where_sighted"], *view["evidence"]]:
        _ = node["object"]
        _ = node["source"]
        _ = node["time_range"]

    snapshot_after = snapshot(full_store)
    query_after = sorted(obj["id"] for obj in full_store.query())

    assert snapshot_after == snapshot_before
    assert query_after == query_before
    assert sighting.serialize(sort_keys=True) == sighting_serialized_before
    assert view["traceability"]["mutation_performed"] is False


def test_projection_with_dict_source_does_not_mutate_objects(sighting):
    identity = stix2.v21.Identity(id=CREATOR_ID, created=T0, modified=T0, name="CERT")
    indicator = stix2.v21.Indicator(
        id=INDICATOR_ID, created=T0, modified=T0,
        indicator_types=["malicious-activity"], pattern_type="stix",
        pattern="[file:name = 'x']",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        od = stix2.v21.ObservedData(
            id=OD_1_ID, created=T1, modified=T1,
            first_observed=T0, last_observed=T1, number_observed=1,
            objects={"0": {"type": "file", "name": "x"}},
        )
    objects = [identity, indicator, od]
    id_map = {obj["id"]: obj for obj in objects}
    before = {k: v.serialize(sort_keys=True) for k, v in id_map.items()}

    view = build_sighting_evidence_view(
        make_sighting(observed_data_refs=[OD_1_ID], where_sighted_refs=[]),
        id_map,
    )
    assert view["evidence_status"] == EVIDENCE_SUFFICIENT
    after = {k: v.serialize(sort_keys=True) for k, v in id_map.items()}
    assert after == before


# ---------------------------------------------------------------------------
# Version coverage / error handling
# ---------------------------------------------------------------------------

def test_v20_sighting_is_supported():
    identity = stix2.v20.Identity(
        id=CREATOR_ID, created=T0, modified=T0,
        name="Old CERT", identity_class="organization",
    )
    indicator = stix2.v20.Indicator(
        id=INDICATOR_ID, created=T0, modified=T0,
        labels=["malicious-activity"],
        pattern="[file:name = 'evil.exe']",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        od = stix2.v20.ObservedData(
            id=OD_1_ID, created=T1, modified=T1,
            first_observed=T0, last_observed=T1, number_observed=3,
            objects={"0": {"type": "file", "name": "evil.exe"}},
        )
    sighting_v20 = stix2.v20.Sighting(
        id=REPORT_ID, created=T2, modified=T3,
        sighting_of_ref=INDICATOR_ID, first_seen=T0, last_seen=T3,
        count=4, observed_data_refs=[OD_1_ID],
        where_sighted_refs=[CREATOR_ID],
    )
    store = stix2.MemoryStore([identity, indicator, od])
    view = sighting_v20.evidence_view(store)

    assert view["report"]["type"] == "sighting"
    assert view["reported_count"] == 4
    assert view["evidence_status"] == EVIDENCE_SUFFICIENT
    assert view["evidence"][0]["observation"]["number_observed"] == 3
    assert view["organizations"][0]["name"] == "Old CERT"


def test_non_sighting_object_raises():
    report = stix2.v21.Report(
        id="report--22222222-2222-4222-8222-222222222222",
        created=T0, modified=T0, published=T0, name="Not a sighting",
        report_types=["threat-report"], object_refs=[INDICATOR_ID],
    )
    with pytest.raises(ValueError, match="sighting"):
        build_sighting_evidence_view(report)


def test_missing_sighting_id_raises():
    with pytest.raises(ValueError, match="id"):
        build_sighting_evidence_view({"type": "sighting", "sighting_of_ref": INDICATOR_ID})


def test_unsupported_source_type_raises():
    with pytest.raises(TypeError):
        build_sighting_evidence_view(make_sighting(), source=12345)


def test_store_methods_and_boolean_verdict_aliases(sighting, full_store):
    full_store.add(sighting)

    view_by_id = full_store.sighting_evidence_view(REPORT_ID)
    assert view_by_id["report_id"] == REPORT_ID
    assert view_by_id["evidence_status"] == EVIDENCE_SUFFICIENT
    assert view_by_id.evidence_complete is True
    assert view_by_id.has_sufficient_evidence is True
    assert view_by_id.evidence_partial is False
    assert view_by_id.insufficient_evidence is False

    view_by_obj = full_store.evidence_view(sighting)
    assert view_by_obj["evidence_status"] == EVIDENCE_SUFFICIENT

    empty = stix2.MemoryStore()
    missing_view = empty.sighting_evidence_view(make_sighting())
    assert missing_view.evidence_status == EVIDENCE_INSUFFICIENT
    assert missing_view.insufficient_evidence is True
    assert missing_view.has_sufficient_evidence is False
    assert missing_view.evidence_complete is False

    from stix2.sighting_evidence import ObjectResolver
    resolver = ObjectResolver.from_source(full_store)
    assert resolver.kind == "datastore"
    assert resolver(OD_1_ID) is not None
    assert resolver("observed-data--00000000-0000-4000-8000-0000000000aa") is None
