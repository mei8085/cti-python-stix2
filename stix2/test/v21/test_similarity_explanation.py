"""Tests for the STIX object similarity explanation API.

These tests pin down the contract of the explanation layer added to
``stix2.equivalence.object``:

* every participating property row and its weight contribution reconstructs
  the total score and the ``score >= threshold`` verdict;
* properties missing on one side are reported as not participating and are
  never counted as opposing evidence;
* reference comparisons disclose their evidence source (datastore
  de-reference, revision maximisation or identifier fallback) and the content
  that did not participate;
* explanation numbers agree with the existing ``object_similarity`` /
  ``object_equivalence`` entry points and their legacy ``prop_scores``;
* consecutive comparisons stay independent (fresh per-call state, no mutable
  default leakage).
"""

import json

import pytest

import stix2
import stix2.equivalence.object as eqobj
from stix2.equivalence.object import (
    SimilarityExplanation, explain_object_equivalence,
    explain_object_similarity, render_similarity_explanation,
)
from stix2.equivalence.object_explanation import (
    explain_object_similarity as shim_explain,
)

# Deterministic, valid STIX identifiers used across the scenarios.
ID_ORG_A = "identity--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
ID_ORG_B = "identity--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
ID_ORG_C = "identity--cccccccc-cccc-4ccc-8ccc-cccccccccccc"
ID_TA_A = "threat-actor--dddddddd-dddd-4ddd-8ddd-dddddddddddd"
ID_TA_B = "threat-actor--eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
ID_REL_A = "relationship--11111111-1111-4111-8111-111111111111"
ID_REL_B = "relationship--22222222-2222-4222-8222-222222222222"
ID_DOMAIN = "domain-name--33333333-3333-4333-8333-333333333333"
ID_MALWARE = "malware--44444444-4444-4444-8444-444444444444"


def _org(identity_id, name, **kwargs):
    kwargs.setdefault("identity_class", "organization")
    return stix2.v21.Identity(id=identity_id, name=name, **kwargs)


def _walk_nested_explanations(explanation):
    """Yield the root explanation and every nested reference explanation."""
    yield explanation
    for evidence in explanation.reference_evidence:
        for match in evidence.pairs:
            if match.explanation is not None:
                yield from _walk_nested_explanations(match.explanation)


# ---------------------------------------------------------------------------
# Reconstruction of score and threshold verdict
# ---------------------------------------------------------------------------


def test_explanation_is_structured_and_mapping_accessible():
    org1 = _org(ID_ORG_A, "Acme Corporation", sectors=["finance"])
    org2 = _org(ID_ORG_B, "Acme Corporation", sectors=["finance"])
    ex = explain_object_similarity(org1, org2)

    assert isinstance(ex, SimilarityExplanation)
    assert ex.obj1_type == ex.obj2_type == "identity"
    assert ex.obj1_id == ID_ORG_A and ex.obj2_id == ID_ORG_B
    assert ex.score == 100.0
    assert ex["score"] == ex.score
    assert ex["similarity_score"] == ex.score
    assert dict(ex)["score"] == ex.score
    assert len(ex) == len(SimilarityExplanation.__dataclass_fields__)
    # The whole structure is JSON serialisable.
    json.dumps(ex.to_dict(), default=str)
    json.dumps(ex.as_dict(), default=str)


def test_participating_rows_reconstruct_score_and_threshold():
    """The weighted rows must jointly reproduce matching_score, sum_weights,
    the 0-100 score and the threshold boolean."""
    org1 = _org(
        ID_ORG_A, "Acme Corp", sectors=["finance", "technology"],
    )
    org2 = _org(ID_ORG_B, "Acme Corporation", identity_class="organization")

    threshold = 70
    ex = explain_object_similarity(org1, org2, threshold=threshold)

    # Exactly the two properties present on both sides participated.
    assert [c.property for c in ex.contributions] == ["name", "identity_class"]

    sum_contrib = sum(c.contributing_score for c in ex.contributions)
    sum_weight = sum(c.weight for c in ex.contributions)
    assert sum_contrib == pytest.approx(ex.matching_score)
    assert sum_weight == pytest.approx(ex.sum_weights)
    assert sum(c.weight_share for c in ex.contributions) == pytest.approx(1.0)

    for row in ex.contributions:
        assert row.weight > 0
        assert 0.0 <= row.match_score <= 1.0
        assert row.contributing_score == pytest.approx(row.weight * row.match_score)
        assert row.weight_share == pytest.approx(row.weight / ex.sum_weights)

    reconstructed = sum_contrib / sum_weight * 100.0
    assert reconstructed == pytest.approx(ex.score, abs=1e-9)
    assert ex.reconciliation["reconciles"] is True
    assert ex.reconciliation["absolute_difference"] <= 1e-9

    # Threshold conclusion is reconstructable from the reported score.
    assert ex.threshold == threshold
    assert ex.equivalent is (ex.score >= threshold)
    assert ex.margin == pytest.approx(ex.score - threshold)
    assert ex.recommendation == ("merge" if ex.equivalent else "do_not_merge")


def test_explanation_agrees_with_existing_scoring_entry_and_prop_scores():
    org1 = _org(ID_ORG_A, "Heartbleed Research")
    org2 = _org(ID_ORG_B, "Heartbleed Research")

    legacy = {}
    entry_score = eqobj.object_similarity(org1, org2, legacy)
    ex = explain_object_similarity(org1, org2)

    assert ex.score == pytest.approx(entry_score)
    assert ex.prop_scores["matching_score"] == pytest.approx(legacy["matching_score"])
    assert ex.prop_scores["sum_weights"] == pytest.approx(legacy["sum_weights"])
    for prop, score_entry in legacy.items():
        if prop in ("matching_score", "sum_weights"):
            continue
        assert ex.prop_scores[prop]["weight"] == score_entry["weight"]
        assert ex.prop_scores[prop]["contributing_score"] == pytest.approx(
            score_entry["contributing_score"]
        )

    # The Environment entry point and the equivalence entry agree too.
    env = stix2.Environment()
    env_score = env.object_similarity(org1, org2)
    env_ex = env.explain_object_similarity(org1, org2)
    assert env_ex.score == pytest.approx(env_score) == pytest.approx(entry_score)
    assert env.object_similarity_explanation is env.explain_object_similarity

    eq_bool = env.object_equivalence(org1, org2, threshold=80)
    eq_ex = explain_object_equivalence(org1, org2, threshold=80)
    assert eq_ex.equivalent is eq_bool
    assert env.explain_object_equivalence(org1, org2, threshold=80).equivalent is eq_bool

    # The shim module exposes the same function.
    assert shim_explain is explain_object_similarity


def test_threshold_boundary_uses_greater_or_equal():
    org1 = _org(ID_ORG_A, "Same Name")
    org2 = _org(ID_ORG_B, "Same Name")
    # Identical objects -> score exactly 100.
    ex = explain_object_similarity(org1, org2, threshold=100)
    assert ex.score == 100.0
    assert ex.equivalent is True
    assert ex.recommendation == "merge"

    ex_high = explain_object_similarity(org1, org2, threshold=100.01)
    assert ex_high.equivalent is False
    assert ex_high.recommendation == "do_not_merge"


def test_low_similarity_pair_is_do_not_merge_with_evidence():
    vul1 = stix2.v21.Vulnerability(
        id="vulnerability--55555555-5555-4555-8555-555555555555",
        name="Heartbleed",
        external_references=[
            {"url": "https://example", "source_name": "some-source"},
        ],
    )
    vul2 = stix2.v21.Vulnerability(
        id="vulnerability--66666666-6666-4666-8666-666666666666",
        name="Foo",
        external_references=[
            {"url": "https://example2", "source_name": "some-source2"},
        ],
    )
    ex = explain_object_similarity(vul1, vul2, threshold=70)
    assert ex.score == pytest.approx(0.0, abs=1e-9)
    assert ex.equivalent is False
    assert ex.recommendation == "do_not_merge"
    # Both configured properties participated (weights 30 + 70 = 100) even
    # though all match ratios are zero: zero matches are evidence here because
    # the attributes were provided on both sides.
    assert ex.sum_weights == 100
    assert {c.property for c in ex.contributions} == {
        "name", "external_references",
    }
    assert ex.reconciliation["reconciles"]


# ---------------------------------------------------------------------------
# Missing information must not become opposing evidence
# ---------------------------------------------------------------------------


def test_missing_property_is_reported_but_excluded_from_denominator():
    org_with_sectors = _org(
        ID_ORG_A, "Acme", identity_class="organization",
        sectors=["finance", "infrastructure"],
    )
    org_without_sectors = _org(ID_ORG_B, "Acme", identity_class="organization")

    ex = explain_object_similarity(org_with_sectors, org_without_sectors)

    participating = {c.property for c in ex.contributions}
    assert "sectors" not in participating
    assert {"name", "identity_class"} <= participating
    assert ex.sum_weights == 80  # 60 (name) + 20 (identity_class), not 100

    skipped = {item.property: item for item in ex.not_participating}
    assert "sectors" in skipped
    assert skipped["sectors"].reason == "missing_on_obj2"
    assert "not treated as evidence" in skipped["sectors"].detail

    # The score equals a comparison where neither side provides sectors: the
    # absent attribute changes nothing about the denominator.
    org_neither1 = _org(ID_ORG_C, "Acme", identity_class="organization")
    org_neither2 = _org(
        "identity--77777777-7777-4777-8777-777777777777",
        "Acme", identity_class="organization",
    )
    ex_neither = explain_object_similarity(org_neither1, org_neither2)
    assert ex.score == pytest.approx(ex_neither.score)
    assert ex_neither.sum_weights == 80
    assert any(item.property == "sectors" and item.reason == "absent_on_both"
               for item in ex_neither.not_participating)


def test_unconfigured_type_yields_insufficient_evidence_not_fake_zero_verdict():
    custom1 = {
        "type": "x-unknown-org",
        "id": "x-unknown-org--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
        "name": "Whatever",
    }
    custom2 = {
        "type": "x-unknown-org",
        "id": "x-unknown-org--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0062",
        "name": "Different",
    }
    ex = explain_object_similarity(custom1, custom2, threshold=70)
    assert ex.score == 0
    assert ex.contributions == ()
    assert ex.recommendation == "insufficient_evidence"
    assert ex.equivalent is False  # mirrors object_equivalence's score>=threshold
    assert any(item.reason == "type_not_configured" for item in ex.not_participating)
    # The legacy entry gives the same raw score.
    assert eqobj.object_similarity(custom1, custom2) == 0


# ---------------------------------------------------------------------------
# Independence between consecutive comparisons
# ---------------------------------------------------------------------------


def test_consecutive_comparisons_do_not_leak_state():
    org1 = _org(ID_ORG_A, "Acme Corp", sectors=["finance"])
    org2 = _org(ID_ORG_B, "Acme Corp", sectors=["finance"])
    tool1 = stix2.v21.Tool(
        id="tool--88888888-8888-4888-8888-888888888888",
        name="Random Software", tool_types=["information-gathering"],
    )
    tool2 = stix2.v21.Tool(
        id="tool--99999999-9999-4999-9999-999999999999",
        name="Totally Different Tool", tool_types=["other"],
    )

    first = explain_object_similarity(org1, org2)
    second = explain_object_similarity(tool1, tool2)
    first_again = explain_object_similarity(org1, org2)

    assert {c.property for c in first.contributions} == {
        "name", "identity_class", "sectors",
    }
    assert {c.property for c in second.contributions} == {
        "tool_types", "name",
    }
    assert {c.property for c in first_again.contributions} == {
        "name", "identity_class", "sectors",
    }
    # The repeated org comparison is identical to the first, and neither
    # explanation contains rows from the intervening tool comparison.
    assert first_again.score == first.score == 100.0
    assert [c.property for c in first_again.contributions] == [
        c.property for c in first.contributions
    ]
    assert all("tool" not in c.property for c in first.contributions)
    assert all("identity" not in c.property for c in second.contributions)

    # Calling the legacy entry without an explicit prop_scores repeatedly must
    # not share a mutable default dictionary.
    assert eqobj.object_similarity.__defaults__[0] is None
    assert stix2.Environment.object_similarity.__defaults__[0] is None
    score_org = stix2.Environment().object_similarity(org1, org2)
    score_tool = stix2.Environment().object_similarity(tool1, tool2)
    score_org_again = stix2.Environment().object_similarity(org1, org2)
    assert score_org == score_org_again == 100.0
    assert score_tool != 100.0


# ---------------------------------------------------------------------------
# Reference comparison provenance
# ---------------------------------------------------------------------------


def test_reference_evidence_reports_datastore_source_and_nested_evidence():
    org_a = _org(ID_ORG_A, "Acme Org")
    org_b = _org(ID_ORG_B, "Acme Org")
    ta_a = stix2.v21.ThreatActor(id=ID_TA_A, name="Evil Group")
    ta_b = stix2.v21.ThreatActor(id=ID_TA_B, name="Evil Group")

    rel1 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_A, target_ref=ID_ORG_A,
        id=ID_REL_A,
    )
    rel2 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_B, target_ref=ID_ORG_B,
        id=ID_REL_B,
    )
    ds1 = stix2.MemoryStore([org_a, ta_a])
    ds2 = stix2.MemoryStore([org_b, ta_b])

    ex = explain_object_similarity(rel1, rel2, ds1=ds1, ds2=ds2)
    assert ex.score == 100.0
    assert ex.reconciliation["reconciles"]

    ref_rows = {c.property: c for c in ex.contributions if c.evidence}
    assert set(ref_rows) == {"source_ref", "target_ref"}

    for prop, row in ref_rows.items():
        ev = row.evidence
        assert ev.resolution == "datastore_dereference"
        assert ev.datastore_available is True
        assert ev.datastore_sources["ds1"]["class"] == "MemoryStore"
        assert ev.datastore_sources["ds2"]["class"] == "MemoryStore"
        assert len(ev.pairs) == 1
        match = ev.pairs[0]
        assert match.lhs_found is match.rhs_found is True
        assert match.match_score == 1.0
        assert match.explanation is not None
        # The nested explanation independently reconstructs its own score and
        # names the attribute(s) the referenced object contributed.
        nested = match.explanation
        assert nested.score == 100.0
        assert nested.reconciliation["reconciles"]
        assert any(c.property == "name" for c in nested.contributions)

    # The root rows still reconstruct the root total including the ref weights.
    assert sum(c.contributing_score for c in ex.contributions) == pytest.approx(
        ex.matching_score
    )


def test_list_reference_evidence_aggregation_and_excluded_refs():
    org_a = _org(ID_ORG_A, "Shared Org")
    org_b = _org(ID_ORG_B, "Shared Org")
    ds1 = stix2.MemorySource([org_a])
    ds2 = stix2.MemorySource([org_b])

    report1 = stix2.v21.Report(
        id="report--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        name="Report from institution A",
        published="2021-05-09T08:22:22Z",
        object_refs=[ID_ORG_A, ID_MALWARE, ID_DOMAIN],
    )
    report2 = stix2.v21.Report(
        id="report--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        name="Report from institution B",
        published="2021-05-09T08:22:22Z",
        object_refs=[ID_ORG_B],
    )

    ex = explain_object_similarity(report1, report2, ds1=ds1, ds2=ds2)
    # name (30) is a partial string match between the two report names;
    # published (10) is exact; object_refs (60) is the list reference check.
    ref_row = next(c for c in ex.contributions if c.property == "object_refs")
    ev = ref_row.evidence
    assert ev.resolution == "datastore_dereference"

    # The identity pair was dereferenced and scored 1.
    identity_matches = [
        m for m in ev.pairs
        if m.lhs_ref == ID_ORG_A and m.rhs_ref == ID_ORG_B
    ]
    assert len(identity_matches) == 1
    assert identity_matches[0].match_score == 1.0
    assert identity_matches[0].explanation is not None

    # The malware ref has no counterpart type on side 2 and the domain ref's
    # type has no weight configuration: both are disclosed as not participating.
    excluded_refs = {
        item["ref"] if isinstance(item, dict) else item
        for item in ev.not_participating
    }
    assert ID_MALWARE in excluded_refs
    assert ID_DOMAIN in excluded_refs

    # The evidence aggregation reconstructs the comparator's 0-1 result and
    # the whole explanation still reconciles with the live entry score.
    assert ev.aggregate_score == pytest.approx(ref_row.match_score)
    assert ex.reconciliation["reconciles"]
    direct = eqobj.object_similarity(report1, report2, ds1=ds1, ds2=ds2)
    assert ex.score == pytest.approx(direct)


def test_reference_fallback_without_datastore_uses_identifiers():
    org_refs = [ID_ORG_A, ID_ORG_C]
    report1 = stix2.v21.Report(
        id="report--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        name="Same Report",
        published="2021-05-09T08:22:22Z",
        object_refs=org_refs,
    )
    report2 = stix2.v21.Report(
        id="report--dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        name="Same Report",
        published="2021-05-09T08:22:22Z",
        object_refs=[ID_ORG_A, ID_ORG_C],
    )
    ps = {}
    score = eqobj.object_similarity(report1, report2, ps)
    assert score == 100.0
    assert ps["object_refs"]["check_type"] == "partial_list_based"

    ex = explain_object_similarity(report1, report2)  # no datastores
    ref_row = next(c for c in ex.contributions if c.property == "object_refs")
    ev = ref_row.evidence
    assert ev.resolution == "id_list_fallback"
    assert ev.datastore_available is False
    assert ref_row.check_type == "partial_list_based"
    assert all(m.explanation is None for m in ev.pairs)
    assert "identifier" in ev.aggregation.lower() or "set" in ev.aggregation.lower()
    assert ex.score == pytest.approx(score)

    # Single-reference fallback: identical reference id strings -> exact match.
    rel1 = stix2.v21.Relationship(
        relationship_type="indicates", source_ref=ID_TA_A, target_ref=ID_ORG_A,
        id=ID_REL_A,
    )
    rel2 = stix2.v21.Relationship(
        relationship_type="indicates", source_ref=ID_TA_A, target_ref=ID_ORG_A,
        id=ID_REL_B,
    )
    ex_rel = explain_object_similarity(rel1, rel2)
    source_row = next(c for c in ex_rel.contributions if c.property == "source_ref")
    assert source_row.evidence.resolution == "id_exact_fallback"
    assert source_row.match_score == 1.0


def test_unresolved_reference_is_disclosed_as_missing_evidence():
    rel1 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_A, target_ref=ID_ORG_A,
        id=ID_REL_A,
    )
    rel2 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_B, target_ref=ID_ORG_B,
        id=ID_REL_B,
    )
    # Stores exist but are empty: the references cannot be de-referenced.
    ds1 = stix2.MemorySource([])
    ds2 = stix2.MemorySource([])

    ex = explain_object_similarity(rel1, rel2, ds1=ds1, ds2=ds2)
    resolutions = [
        m.status
        for ev in ex.reference_evidence
        for m in ev.pairs
    ]
    assert resolutions.count("unresolved_in_datastore") == 2
    unresolved_matches = [
        m for ev in ex.reference_evidence for m in ev.pairs
        if m.status == "unresolved_in_datastore"
    ]
    assert all(m.lhs_found is False and m.rhs_found is False for m in unresolved_matches)
    assert all(m.match_score == 0.0 for m in unresolved_matches)
    # The existing rule still counts the edge weight and yields score 20
    # (relationship_type exact match only); the explanation must match it.
    direct = eqobj.object_similarity(rel1, rel2, ds1=ds1, ds2=ds2)
    assert ex.score == pytest.approx(direct) == pytest.approx(20.0)
    assert ex.reconciliation["reconciles"]
    assert any("could not be resolved" in note for note in ex.notes)


def test_depth_limit_is_recorded_in_nested_not_participating():
    # Two mirrored three-level custom graphs. Root objects reference middle
    # objects which reference leaves. With max_depth=1 the middle comparison
    # runs at depth 0 and its own reference check is skipped.
    leaf1_id = "foo--00000000-0000-4000-8000-000000000001"
    mid1_id = "foo--00000000-0000-4000-8000-000000000002"
    root1_id = "foo--00000000-0000-4000-8000-000000000003"
    leaf2_id = "foo--11111111-1111-4111-8111-111111111111"
    mid2_id = "foo--11111111-1111-4111-8111-111111111112"
    root2_id = "foo--11111111-1111-4111-8111-111111111113"

    graph1 = [
        {"type": "foo", "id": root1_id, "ref": mid1_id, "name": "root"},
        {"type": "foo", "id": mid1_id, "ref": leaf1_id, "name": "mid"},
        {"type": "foo", "id": leaf1_id, "name": "leaf"},
    ]
    graph2 = [
        {"type": "foo", "id": root2_id, "ref": mid2_id, "name": "root"},
        {"type": "foo", "id": mid2_id, "ref": leaf2_id, "name": "mid"},
        {"type": "foo", "id": leaf2_id, "name": "leaf"},
    ]
    ds1 = stix2.MemorySource(graph1)
    ds2 = stix2.MemorySource(graph2)
    custom_weights = {
        "foo": {
            "ref": (50, eqobj.reference_check),
            "name": (50, eqobj.partial_string_based),
        },
    }

    ex = explain_object_similarity(
        graph1[0], graph2[0], ds1=ds1, ds2=ds2, max_depth=1, **custom_weights,
    )
    direct = eqobj.object_similarity(
        graph1[0], graph2[0], ds1=ds1, ds2=ds2, max_depth=1, **custom_weights,
    )
    assert ex.score == pytest.approx(direct)
    assert ex.reconciliation["reconciles"]

    all_skipped = [
        item for frame_ex in _walk_nested_explanations(ex)
        for item in frame_ex.not_participating
    ]
    depth_skips = [item for item in all_skipped if item.reason == "max_depth_exhausted"]
    assert depth_skips, "expected the depth-limited nested ref to be disclosed"
    assert any(item.property == "ref" for item in depth_skips)


# ---------------------------------------------------------------------------
# Custom comparator methods and rendering / errors
# ---------------------------------------------------------------------------


def test_custom_method_result_is_reconstructable():
    def custom_method(obj1, obj2, prop_scores=None, **weights):
        return 96.0, 100.0

    weights = {
        "tool": {
            "tool_types": (20, eqobj.partial_list_based),
            "name": (80, eqobj.partial_string_based),
            "method": custom_method,
        },
    }
    tool1 = stix2.v21.Tool(
        id="tool--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name="Any Tool",
    )
    tool2 = stix2.v21.Tool(
        id="tool--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", name="Other Tool",
    )
    ex = explain_object_similarity(tool1, tool2, **weights)
    assert ex.score == 96.0
    assert ex.reconciliation["reconciles"]
    method_rows = [c for c in ex.contributions if c.custom_method]
    assert len(method_rows) == 1
    assert method_rows[0].weight == 100.0
    assert method_rows[0].contributing_score == 96.0


def test_render_report_contains_verdict_reconstruction_and_evidence():
    org1 = _org(ID_ORG_A, "Acme Corp", sectors=["finance"])
    org2 = _org(ID_ORG_B, "Acme Corporation")  # sectors missing on this side
    ex = explain_object_similarity(org1, org2, threshold=70)
    text = render_similarity_explanation(ex)

    assert "STIX entity similarity explanation" in text
    assert "Score reconstruction" in text
    assert "Participating attributes" in text
    assert "name" in text and "identity_class" in text
    assert "sectors" in text  # appears in the not-participating section
    assert "did NOT participate" in text
    assert "MERGE RECOMMENDED" in text
    # The renderer's own arithmetic line must agree with the explanation.
    assert "%.4f" % ex.score in text


def test_render_reference_report_names_evidence_and_missing_content():
    org_a = _org(ID_ORG_A, "Acme Org")
    org_b = _org(ID_ORG_B, "Acme Org")
    rel1 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_A, target_ref=ID_ORG_A,
        id=ID_REL_A,
    )
    rel2 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_TA_B, target_ref=ID_ORG_B,
        id=ID_REL_B,
    )
    ex = explain_object_similarity(
        rel1, rel2,
        ds1=stix2.MemoryStore([org_a]), ds2=stix2.MemoryStore([org_b]),
    )
    text = ex.to_text()
    assert "Reference comparisons - evidence provenance" in text
    assert "datastore_dereference" in text
    assert ID_ORG_A in text and ID_ORG_B in text
    assert "MemoryStore" in text
    # Nested explanation is rendered indented.
    assert "STIX entity similarity explanation" in text


def test_versioning_checks_reports_revision_candidates_and_best():
    org_a = _org(ID_ORG_A, "Acme Org")
    org_b_old = _org(
        ID_ORG_B, "Acme Old Name",
        created="2019-01-01T00:00:00Z", modified="2019-01-01T00:00:00Z",
    )
    org_b_new = org_b_old.new_version(name="Acme Org", modified="2021-01-01T00:00:00Z")

    rel1 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_ORG_A, target_ref=ID_ORG_A,
        id=ID_REL_A,
    )
    rel2 = stix2.v21.Relationship(
        relationship_type="targets", source_ref=ID_ORG_B, target_ref=ID_ORG_B,
        id=ID_REL_B,
    )
    ds1 = stix2.MemoryStore([org_a])
    ds2 = stix2.MemoryStore([org_b_old, org_b_new])

    ex = explain_object_similarity(
        rel1, rel2, ds1=ds1, ds2=ds2, versioning_checks=True,
    )
    direct = eqobj.object_similarity(
        rel1, rel2, ds1=ds1, ds2=ds2, versioning_checks=True,
    )
    assert ex.score == pytest.approx(direct) == 100.0

    target_row = next(c for c in ex.contributions if c.property == "target_ref")
    ev = target_row.evidence
    assert ev.resolution == "versioned_dereference"
    candidate_matches = [m for m in ev.pairs if m.status == "version_candidate"]
    assert len(candidate_matches) == 2  # old and new revisions of org B
    best = [m for m in candidate_matches if m.selected_best]
    assert len(best) == 1
    assert best[0].match_score == 1.0
    assert best[0].explanation is not None and best[0].explanation.score == 100.0
    # The losing revision's nested score is visible as provenance too.
    losing = [m for m in candidate_matches if not m.selected_best][0]
    assert losing.match_score < 1.0
    assert losing.explanation is not None


def test_type_and_spec_mismatch_errors_match_entry_point():
    org = _org(ID_ORG_A, "Acme")
    indicator = stix2.v21.Indicator(
        id="indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        indicator_types=["malicious-activity"],
        pattern="[ipv4-addr:value = '192.168.1.1']",
        pattern_type="stix",
    )
    with pytest.raises(ValueError, match="must be of the same type"):
        explain_object_similarity(org, indicator)
    with pytest.raises(ValueError, match="must be of the same type"):
        eqobj.object_similarity(org, indicator)

    ind21 = stix2.v21.Indicator(
        id="indicator--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        indicator_types=["malicious-activity"],
        pattern="[ipv4-addr:value = '10.0.0.1']",
        pattern_type="stix",
    )
    ind20 = stix2.v20.Indicator(
        id="indicator--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        labels=["malicious-activity"],
        pattern="[ipv4-addr:value = '10.0.0.1']",
    )
    with pytest.raises(ValueError, match="same spec version"):
        explain_object_similarity(ind21, ind20)
    # With the override the explanation runs and still matches the entry.
    ex = explain_object_similarity(ind21, ind20, ignore_spec_version=True)
    direct = eqobj.object_similarity(ind21, ind20, ignore_spec_version=True)
    assert ex.score == pytest.approx(direct)
