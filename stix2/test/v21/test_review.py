"""Tests for the read-only opinion/note review aggregation view.

These tests encode the review-view contract from task 788:

* opinions are grouped by the intelligence objects they cite, with level and
  explanation;
* notes are preserved with content/source but never counted as votes;
* every preserved version (including attitude changes and revocations) stays
  as separate evidence with time and author attribution;
* objects sharing a review material (report/grouping/explicit descriptor)
  trace back to it;
* unresolved references are reported separately;
* the aggregation never infers consensus and never mutates inputs.
"""

import datetime as dt
import json
import random

import pytest
import pytz

import stix2
from stix2.review import (
    DEFAULT_MATERIAL_TYPES, NoteRecord, OpinionRecord, ReviewAggregator,
    ReviewView, build_review_view,
)

UTC = pytz.utc

# Fixed ids so assertions are stable.
IDENTITY_A = "identity--11111111-1111-4111-8111-111111111111"
IDENTITY_B = "identity--22222222-2222-4222-8222-222222222222"
THREAT_ACTOR = "threat-actor--33333333-3333-4333-8333-333333333333"
INDICATOR = "indicator--44444444-4444-4444-8444-444444444444"
REPORT = "report--55555555-5555-4555-8555-555555555555"
GROUPING = "grouping--99999999-9999-4999-8999-999999999999"
OPINION_CHAIN = "opinion--66666666-6666-4666-8666-666666666666"
OPINION_B = "opinion--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
NOTE_ID = "note--77777777-7777-4777-8777-777777777777"
MISSING_REF = "relationship--88888888-8888-4888-8888-888888888888"
MISSING_REF_2 = "indicator--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CUSTOM_MATERIAL = "x-review-material--cccccccc-cccc-4ccc-8ccc-cccccccccccc"

T0 = dt.datetime(2026, 1, 1, 9, 0, 0, tzinfo=UTC)
T1 = dt.datetime(2026, 1, 2, 9, 0, 0, tzinfo=UTC)
T2 = dt.datetime(2026, 1, 3, 9, 0, 0, tzinfo=UTC)
T3 = dt.datetime(2026, 1, 4, 9, 0, 0, tzinfo=UTC)

SHA256 = "a" * 64


@pytest.fixture
def corpus():
    """A rich corpus: two identities, two intel objects, one shared report,
    an opinion version chain (same author changes agree -> disagree), a
    cross-target note, a second opinion and an unresolved citation."""
    identity_a = stix2.Identity(
        id=IDENTITY_A, name="Analyst Org A", identity_class="organization",
        created=T0, modified=T0,
    )
    identity_b = stix2.Identity(
        id=IDENTITY_B, name="Analyst Org B", identity_class="organization",
        created=T0, modified=T0,
    )
    threat_actor = stix2.ThreatActor(
        id=THREAT_ACTOR, name="WolfGroup", created=T0, modified=T0,
        created_by_ref=IDENTITY_A,
    )
    indicator = stix2.Indicator(
        id=INDICATOR, name="sample hash",
        pattern="[file:hashes.'SHA-256' = '" + SHA256 + "']",
        pattern_type="stix", created=T0, modified=T0,
        created_by_ref=IDENTITY_A,
    )
    report = stix2.Report(
        id=REPORT, name="January review package", published=T0,
        created=T0, modified=T0, created_by_ref=IDENTITY_A,
        object_refs=[THREAT_ACTOR, INDICATOR],
    )
    grouping = stix2.Grouping(
        id=GROUPING, name="Pivot indicators", context="suspicious-activity",
        created=T0, modified=T0, created_by_ref=IDENTITY_A,
        object_refs=[INDICATOR],
    )

    opinion_v1 = stix2.Opinion(
        id=OPINION_CHAIN, created=T0, modified=T1, created_by_ref=IDENTITY_A,
        opinion="agree", explanation="Initially plausible targeting.",
        object_refs=[THREAT_ACTOR],
    )
    # Same stable id + author, later attitude: a new version, not a replacement.
    opinion_v2 = stix2.new_version(
        opinion_v1, opinion="disagree",
        explanation="New infrastructure evidence contradicts the claim.",
        modified=T2,
    )
    opinion_b = stix2.Opinion(
        id=OPINION_B, created=T1, modified=T1, created_by_ref=IDENTITY_B,
        opinion="strongly-agree", explanation="Corroborated by telemetry.",
        authors=["Analyst Qu"],
        object_refs=[INDICATOR],
    )
    note = stix2.Note(
        id=NOTE_ID, created=T1, modified=T1, created_by_ref=IDENTITY_A,
        content="Side note: pivot to the registered domains first.",
        abstract="pivot hint", authors=["Lin"],
        object_refs=[THREAT_ACTOR, INDICATOR],
    )
    opinion_missing = stix2.Opinion(
        created=T1, modified=T1, created_by_ref=IDENTITY_B,
        opinion="neutral", explanation="References a relationship we do not have.",
        object_refs=[MISSING_REF],
    )
    return {
        "objects": [
            identity_a, identity_b, threat_actor, indicator, report, grouping,
            opinion_v1, opinion_v2, opinion_b, note, opinion_missing,
        ],
        "identity_a": identity_a,
        "identity_b": identity_b,
        "threat_actor": threat_actor,
        "indicator": indicator,
        "report": report,
        "grouping": grouping,
        "opinion_v1": opinion_v1,
        "opinion_v2": opinion_v2,
        "opinion_b": opinion_b,
        "note": note,
        "opinion_missing": opinion_missing,
    }


@pytest.fixture
def view(corpus):
    return build_review_view(corpus["objects"])


# ---------------------------------------------------------------------------
# API surface
# ---------------------------------------------------------------------------


def test_public_api_exported():
    assert stix2.ReviewView is ReviewView
    assert stix2.build_review_view is build_review_view
    assert stix2.ReviewAggregator is ReviewAggregator
    assert stix2.ReviewMaterial is stix2.review.ReviewMaterial
    # The v21 import path re-exports the same implementation.
    from stix2.v21.review import ReviewView as V21View
    assert V21View is ReviewView
    # Convenience aliases all call the same contract entry point.
    assert stix2.aggregate_reviews is build_review_view
    assert stix2.build_review_summary is build_review_view
    assert stix2.summarize_reviews is build_review_view
    assert stix2.create_review_view is build_review_view


def test_aggregator_and_class_construction_paths(corpus):
    aggregator = ReviewAggregator()
    aggregator.add(corpus["objects"])
    assert isinstance(aggregator.build(), ReviewView)

    assert ReviewView.build(corpus["objects"]).counts == build_review_view(
        corpus["objects"],
    ).counts
    assert ReviewView.aggregate(corpus["objects"]).__class__ is ReviewView
    assert build_review_view(corpus["objects"]).__class__ is ReviewView


def test_datastore_review_view_methods(corpus):
    store = stix2.MemoryStore()
    store.add(corpus["objects"])
    # DataStoreMixin entry point on the store itself.
    store_view = store.review_view()
    assert isinstance(store_view, ReviewView)
    assert store_view.counts["opinion_versions"] == 4
    assert store_view[THREAT_ACTOR].resolved is True
    # DataSource entry point on the underlying source.
    source_view = store.source.review_view()
    assert source_view.counts == store_view.counts
    # The convenience method accepts forwarded kwargs.
    custom = store.review_view(material_types=())
    assert custom.counts["materials"] == 0


def test_extra_entry_point_aliases(corpus):
    import stix2.review as review_module

    for name in (
        "get_review_view", "review_corpus", "correlate_reviews",
        "aggregate_opinions_and_notes", "build_review_report", "review_summary",
    ):
        assert getattr(review_module, name) is build_review_view
    assert review_module.ReviewPackage is review_module.ReviewMaterial
    assert review_module.ReviewDossier is review_module.ReviewMaterial
    assert review_module.aggregate_opinions_and_notes(corpus["objects"]).counts == (
        build_review_view(corpus["objects"]).counts
    )


# ---------------------------------------------------------------------------
# Grouping by referenced intelligence object
# ---------------------------------------------------------------------------


def test_opinions_grouped_by_referenced_object_with_level_and_explanation(view):
    target = view[THREAT_ACTOR]
    assert target.resolved is True
    assert target.type == "threat-actor"
    assert target.object["name"] == "WolfGroup"
    assert len(target.opinions) == 2

    first, second = target.opinions
    assert isinstance(first, OpinionRecord)
    assert first.id == OPINION_CHAIN
    assert first.opinion == "agree"
    assert first.level == "agree"
    assert first.explanation == "Initially plausible targeting."
    assert first.modified == T1
    assert first.created == T0
    assert first.created_by_ref == IDENTITY_A
    assert first.author_name == "Analyst Org A"
    assert first.version_index == 1
    assert first.family_size == 2
    assert first.is_latest is False

    assert second.opinion == "disagree"
    assert second.explanation == (
        "New infrastructure evidence contradicts the claim."
    )
    assert second.modified == T2
    assert second.is_latest is True
    # Author attribution is stable across the attitude change.
    assert second.created_by_ref == IDENTITY_A
    assert second.author_name == "Analyst Org A"


def test_opinion_appears_in_every_referenced_target(corpus):
    # The cross-target note references both objects; add a multi-ref opinion.
    multi = stix2.Opinion(
        id=OPINION_B, created=T1, modified=T1, created_by_ref=IDENTITY_B,
        opinion="neutral", explanation="Spans two objects.",
        object_refs=[THREAT_ACTOR, INDICATOR],
    )
    v = build_review_view([corpus["threat_actor"], corpus["indicator"], multi])
    assert len(v[THREAT_ACTOR].opinions) == 1
    assert v[THREAT_ACTOR].opinions[0].explanation == "Spans two objects."
    assert len(v[INDICATOR].opinions) == 1


def test_target_version_history_preserved(view):
    target = view[THREAT_ACTOR]
    assert len(target.versions) == 1
    version = target.versions[0]
    assert version.id == THREAT_ACTOR
    assert version.created_by_ref == IDENTITY_A
    assert version.modified == T0
    assert version.to_dict()["type"] == "threat-actor"


# ---------------------------------------------------------------------------
# Notes are not votes and keep content + source
# ---------------------------------------------------------------------------


def test_notes_kept_separate_with_content_and_source(corpus, view):
    target = view[THREAT_ACTOR]
    assert len(target.notes) == 1
    note = target.notes[0]
    assert isinstance(note, NoteRecord)
    assert note.id == NOTE_ID
    assert note.content == "Side note: pivot to the registered domains first."
    assert note.text == note.content
    assert note.abstract == "pivot hint"
    assert note.created_by_ref == IDENTITY_A
    assert note.author_name == "Analyst Org A"
    # Free-text authors and identity reference are distinct sources.
    assert note.authors == ["Lin"]
    # The record keeps the original note object as its source, untouched.
    assert note.source_object is corpus["note"]
    assert note.source is corpus["note"]
    # A note record has no opinion level and never enters the tally.
    assert not hasattr(note, "opinion")
    assert target.opinion_counts == {"agree": 1, "disagree": 1}
    assert "content" in note.to_dict()
    assert view.counts["note_versions"] == 1


def test_note_does_not_change_opinion_counts(view):
    indicator_target = view[INDICATOR]
    # One opinion (strongly-agree) + one note on the indicator.
    assert indicator_target.opinion_counts == {"strongly-agree": 1}
    assert indicator_target.note_count == 1
    # The note is not counted as any opinion level.
    total_levels = sum(indicator_target.opinion_counts.values())
    assert total_levels == 1


def test_authors_free_text_preserved_without_identity(corpus):
    note = stix2.Note(
        created=T1, modified=T1,
        content="Anonymous annotation with only free-text authors.",
        authors=["Analyst Liu", "Analyst Park"],
        object_refs=[THREAT_ACTOR],
    )
    view = build_review_view([corpus["threat_actor"], note])
    record = view[THREAT_ACTOR].notes[0]
    assert record.created_by_ref is None
    assert record.author_name is None
    assert record.authors == ["Analyst Liu", "Analyst Park"]


# ---------------------------------------------------------------------------
# Version evidence / attitude change / revocation
# ---------------------------------------------------------------------------


def test_attitude_change_keeps_both_versions_as_evidence(view):
    records = view[THREAT_ACTOR].opinions
    levels = [(r.opinion, r.modified) for r in records]
    assert levels == [("agree", T1), ("disagree", T2)]
    # Raw tally counts both versions -- no collapse to the latest attitude.
    assert view[THREAT_ACTOR].opinion_counts == {"agree": 1, "disagree": 1}
    # chain x2 + opinion_b + opinion_missing = 4 preserved opinion versions.
    assert view.counts["opinion_versions"] == 4


def test_version_chain_from_memory_store_all_versions(corpus):
    store = stix2.MemoryStore()
    store.add(corpus["objects"])
    view = build_review_view(store)
    chain = view[THREAT_ACTOR].opinions
    assert [r.opinion for r in chain] == ["agree", "disagree"]
    # The store itself retains the family history.
    assert len(store.all_versions(OPINION_CHAIN)) == 2
    # Passing both the store and the same list does not double-count.
    overlapping = build_review_view(corpus["objects"], store=store)
    assert overlapping.counts["opinion_versions"] == view.counts["opinion_versions"]
    assert len(overlapping[THREAT_ACTOR].opinions) == 2


def test_revoked_version_retained_and_flagged(corpus):
    op = stix2.Opinion(
        id="opinion--dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        created=T0, modified=T1, created_by_ref=IDENTITY_A,
        opinion="agree", explanation="Before revocation.",
        object_refs=[INDICATOR],
    )
    revoked = stix2.new_version(op, revoked=True, modified=T3)
    view = build_review_view([corpus["indicator"], op, revoked])
    records = view[INDICATOR].opinions
    assert len(records) == 2
    assert records[0].revoked is False
    assert records[1].revoked is True
    assert records[1].to_dict()["revoked"] is True
    # Revocation does not erase the earlier evidence.
    assert records[0].explanation == "Before revocation."


def test_revoke_helper_then_aggregate(corpus):
    op = corpus["opinion_b"]
    revoked = stix2.revoke(op)
    assert revoked.revoked is True
    view = build_review_view([corpus["indicator"], op, revoked])
    records = view[INDICATOR].opinions
    assert len(records) == 2
    assert all(r.id == OPINION_B for r in records)


# ---------------------------------------------------------------------------
# Shared review materials
# ---------------------------------------------------------------------------


def test_report_material_links_all_member_objects(view):
    material = next(m for m in view.materials if m.id == REPORT)
    assert material.type == "report"
    assert material.name == "January review package"
    assert material.member_refs == [THREAT_ACTOR, INDICATOR]
    assert material.current_member_refs == [THREAT_ACTOR, INDICATOR]
    assert material.member_count == 2
    assert len(material.versions) == 1

    ta_links = view[THREAT_ACTOR].materials
    ind_links = view[INDICATOR].materials
    assert any(link.id == REPORT and link.type == "report"
               and link.name == "January review package" for link in ta_links)
    assert any(link.id == REPORT for link in ind_links)
    # Every shared member can trace back to the same material.
    assert {link.id for link in ta_links} & {link.id for link in ind_links} == {REPORT}


def test_grouping_is_also_a_material(view):
    material = next(m for m in view.materials if m.id == GROUPING)
    assert material.type == "grouping"
    assert material.member_refs == [INDICATOR]
    assert any(link.id == GROUPING for link in view[INDICATOR].materials)


def test_material_itself_can_be_review_target():
    report = stix2.Report(
        id=REPORT, name="Reviewed report", published=T0, created=T0, modified=T0,
        object_refs=[THREAT_ACTOR],
    )
    op = stix2.Opinion(
        created=T1, modified=T1, created_by_ref=IDENTITY_A, opinion="agree",
        explanation="The package is sound.", object_refs=[REPORT],
    )
    view = build_review_view([report, op])
    report_target = view[REPORT]
    assert report_target.resolved is True
    assert len(report_target.opinions) == 1
    assert report_target.opinions[0].explanation == "The package is sound."
    material = view.materials[0]
    assert material.id == REPORT
    assert material.target(view) is report_target


def test_explicit_custom_material_descriptor():
    material_descriptor = {
        "id": CUSTOM_MATERIAL,
        "type": "x-review-material",
        "name": "Joint review dossier",
        "object_refs": [THREAT_ACTOR, INDICATOR],
    }
    view = build_review_view(
        [stix2.ThreatActor(id=THREAT_ACTOR, name="T", created=T0, modified=T0),
         stix2.Indicator(id=INDICATOR, name="I",
                         pattern="[url:value = 'http://example.com/']",
                         pattern_type="stix", created=T0, modified=T0)],
        materials=[material_descriptor],
        material_types=(),  # disable report/grouping auto-detection
    )
    assert len(view.materials) == 1
    material = view.materials[0]
    assert material.explicit is True
    assert material.type == "x-review-material"
    assert material.name == "Joint review dossier"
    assert view[THREAT_ACTOR].materials[0].id == CUSTOM_MATERIAL
    assert view[INDICATOR].materials[0].id == CUSTOM_MATERIAL


def test_concrete_material_supplied_only_via_materials_resolves():
    ta = stix2.ThreatActor(id=THREAT_ACTOR, name="Member TA", created=T0, modified=T0)
    report = stix2.Report(
        id=REPORT, name="Explicit-only dossier", published=T0,
        created=T0, modified=T0, object_refs=[THREAT_ACTOR],
    )
    view = build_review_view(
        [ta, stix2.Opinion(
            created=T1, modified=T1, opinion="agree", object_refs=[REPORT],
        )],
        materials=[report],
        material_types=(),
    )
    report_target = view[REPORT]
    assert report_target.resolved is True
    assert report_target.object["name"] == "Explicit-only dossier"
    assert len(report_target.opinions) == 1
    assert view[THREAT_ACTOR].materials[0].id == REPORT
    assert view.unresolved == []


def test_material_version_membership_unioned():
    report_v1 = stix2.Report(
        id=REPORT, name="Report v1", published=T0, created=T0, modified=T0,
        object_refs=[THREAT_ACTOR],
    )
    report_v2 = stix2.new_version(
        report_v1, name="Report v2", modified=T1,
        object_refs=[THREAT_ACTOR, INDICATOR],
    )
    view = build_review_view([report_v1, report_v2])
    material = view.materials[0]
    # Union across versions keeps the object that only appeared in v1.
    assert material.member_refs == [THREAT_ACTOR, INDICATOR]
    assert material.current_member_refs == [THREAT_ACTOR, INDICATOR]
    assert len(material.versions) == 2
    assert material.versions[0].modified == T0
    assert material.versions[1].modified == T1


# ---------------------------------------------------------------------------
# Unresolved references
# ---------------------------------------------------------------------------


def test_unresolved_references_shown_separately(corpus, view):
    assert len(view.unresolved) == 1
    entry = view.unresolved[0]
    assert entry.ref == MISSING_REF
    assert entry.ref_type == "relationship"
    assert len(entry.referrers) == 1
    referrer = entry.referrers[0]
    assert referrer.kind == "opinion"
    assert referrer.id == corpus["opinion_missing"].id
    assert referrer.created_by_ref == IDENTITY_B
    # The unresolved target group still carries the citing evidence.
    target = view[MISSING_REF]
    assert target.resolved is False
    assert target.type == "relationship"
    assert len(target.opinions) == 1
    assert target.opinions[0].opinion == "neutral"
    # And it appears in the serialized unresolved section.
    data = view.to_dict()
    assert data["unresolved"][0]["ref"] == MISSING_REF
    assert data["unresolved"][0]["referenced_by"][0]["kind"] == "opinion"


def test_same_unresolved_ref_grouped_across_referrers():
    op1 = stix2.Opinion(
        created=T1, modified=T1, opinion="agree", object_refs=[MISSING_REF],
    )
    note1 = stix2.Note(
        created=T1, modified=T1, content="also cites the ghost",
        object_refs=[MISSING_REF],
    )
    op2 = stix2.Opinion(
        created=T2, modified=T2, opinion="disagree", object_refs=[MISSING_REF],
    )
    view = build_review_view([op1, note1, op2])
    assert len(view.unresolved) == 1
    entry = view.unresolved[0]
    kinds = sorted(r.kind for r in entry.referrers)
    assert kinds == ["note", "opinion", "opinion"]
    assert set(view.unresolved_refs) == {MISSING_REF}


def test_unresolved_material_members_tagged():
    report = {
        "type": "report", "spec_version": "2.1", "id": REPORT,
        "name": "Report with a ghost member", "published": "2026-01-01T09:00:00Z",
        "created": "2026-01-01T09:00:00Z", "modified": "2026-01-01T09:00:00Z",
        "object_refs": [MISSING_REF_2],
    }
    view = build_review_view([report])
    entry = next(u for u in view.unresolved if u.ref == MISSING_REF_2)
    assert any(r.kind == "material" and r.id == REPORT for r in entry.referrers)


def test_resolver_fallback_can_resolve_refs():
    ta = stix2.ThreatActor(id=THREAT_ACTOR, name="Resolved later",
                           created=T0, modified=T0)
    op = stix2.Opinion(
        created=T1, modified=T1, opinion="agree", object_refs=[THREAT_ACTOR],
    )
    view = build_review_view(
        [op], resolver=lambda ref_id: ta if ref_id == THREAT_ACTOR else None,
    )
    target = view[THREAT_ACTOR]
    assert target.resolved is True
    assert target.object["name"] == "Resolved later"
    assert view.unresolved == []


# ---------------------------------------------------------------------------
# No consensus inference / read-only
# ---------------------------------------------------------------------------


def test_no_consensus_or_score_is_computed(corpus):
    view = build_review_view(corpus["objects"])
    # No verdict-like attributes on the view or targets.
    for forbidden in ("consensus", "majority", "consensus_level", "score",
                      "aggregate_stance", "verdict"):
        assert not hasattr(view, forbidden), forbidden
        for target in view.targets:
            assert not hasattr(target, forbidden), forbidden
    blob = json.dumps(view.to_dict(), ensure_ascii=False)
    for forbidden in ("consensus", "majority", "consensus_score", "verdict"):
        assert forbidden not in blob.lower()


def test_raw_tally_is_descriptive_only():
    ops = [
        stix2.Opinion(created=T0, modified=T0, opinion="agree",
                      object_refs=[THREAT_ACTOR]),
        stix2.Opinion(created=T1, modified=T1, opinion="agree",
                      object_refs=[THREAT_ACTOR]),
        stix2.Opinion(created=T2, modified=T2, opinion="disagree",
                      object_refs=[THREAT_ACTOR]),
    ]
    view = build_review_view(ops)
    target = view[THREAT_ACTOR]
    assert target.opinion_counts == {"agree": 2, "disagree": 1}
    assert view.opinion_level_counts() == {"agree": 2, "disagree": 1}
    # Canonical level order is used when presenting tallies.
    assert list(target.opinion_counts) == ["disagree", "agree"]


def test_original_objects_are_not_mutated(corpus):
    originals = corpus["objects"]
    before = {id(obj): obj.serialize() for obj in originals}
    view = build_review_view(originals)
    # Access every result and serialize the view as well.
    _ = view.to_json(pretty=True)
    _ = view.render_text()
    for obj in originals:
        assert obj.serialize() == before[id(obj)]
    # The view never writes into a store either.
    store = stix2.MemoryStore()
    store.add(originals)
    store_before = {k: len(v.all_versions) if hasattr(v, "all_versions") else 1
                    for k, v in store._data.items()}
    build_review_view(store)
    store_after = {k: len(v.all_versions) if hasattr(v, "all_versions") else 1
                   for k, v in store._data.items()}
    assert store_before == store_after


def test_dict_inputs_are_not_mutated():
    data = [
        {
            "type": "threat-actor", "spec_version": "2.1", "id": THREAT_ACTOR,
            "name": "Dict TA", "created": "2026-01-01T09:00:00Z",
            "modified": "2026-01-01T09:00:00Z",
        },
        {
            "type": "opinion", "spec_version": "2.1", "id": OPINION_B,
            "created": "2026-01-02T09:00:00Z", "modified": "2026-01-02T09:00:00Z",
            "opinion": "agree", "explanation": "dict opinion",
            "object_refs": [THREAT_ACTOR],
        },
    ]
    snapshot = json.dumps(data, sort_keys=True)
    view = build_review_view(data)
    assert json.dumps(data, sort_keys=True) == snapshot
    assert view[THREAT_ACTOR].opinions[0].explanation == "dict opinion"


# ---------------------------------------------------------------------------
# Input shapes, determinism and serialization
# ---------------------------------------------------------------------------


def test_accepts_bundle_input(corpus):
    bundle = stix2.Bundle(corpus["objects"])
    view = build_review_view(bundle)
    assert view.counts["opinion_versions"] == 4
    assert view[THREAT_ACTOR].resolved is True


def test_accepts_plain_dict_bundle():
    bundle = {
        "type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001",
        "objects": [
            {
                "type": "note", "spec_version": "2.1", "id": NOTE_ID,
                "created": "2026-01-02T09:00:00.000Z",
                "modified": "2026-01-02T09:00:00.000Z",
                "content": "Bundle note", "object_refs": [THREAT_ACTOR],
            },
        ],
    }
    view = build_review_view(bundle)
    note = view[THREAT_ACTOR].notes[0]
    assert note.content == "Bundle note"
    assert note.modified == dt.datetime(2026, 1, 2, 9, 0, tzinfo=UTC)


def test_shuffled_input_is_deterministic(corpus):
    ordered = build_review_view(corpus["objects"])
    rng = random.Random(20261204)
    shuffled = list(corpus["objects"])
    rng.shuffle(shuffled)
    shuffled_view = build_review_view(shuffled)
    assert shuffled_view.to_json() == ordered.to_json()


def test_to_dict_is_json_safe_and_roundtrips(corpus, view):
    data = view.to_dict()
    encoded = json.dumps(data, ensure_ascii=False)
    reparsed = json.loads(encoded)
    assert set(reparsed.keys()) == {
        "objects", "materials", "unresolved", "opinion_records",
        "note_records", "opinion_level_counts", "counts",
    }
    assert reparsed["counts"]["opinion_versions"] == 4
    # Mapping access works on the view.
    assert view.get(THREAT_ACTOR) is view[THREAT_ACTOR]
    assert len(view) == len(data["objects"])
    assert THREAT_ACTOR in view


def test_render_text_presents_all_evidence(corpus, view):
    text = view.render_text()
    assert "WolfGroup" in text
    assert "Initially plausible targeting." in text
    assert "New infrastructure evidence contradicts the claim." in text
    assert "Side note: pivot to the registered domains first." in text
    assert REPORT in text
    assert MISSING_REF in text
    assert "not infer consensus" in text
    # render via module-level function agrees with the method.
    from stix2.review import render_review_view
    assert render_review_view(view) == text


def test_empty_corpus_returns_empty_view():
    view = build_review_view([])
    assert isinstance(view, ReviewView)
    assert len(view) == 0
    assert view.materials == []
    assert view.unresolved == []
    assert view.to_dict()["counts"] == {
        "referenced_objects": 0,
        "resolved_objects": 0,
        "unresolved_refs": 0,
        "opinion_versions": 0,
        "note_versions": 0,
        "materials": 0,
        "opinion_targets": 0,
        "note_targets": 0,
    }
    assert "STIX review view" in view.render_text()


def test_default_material_types_constant():
    assert DEFAULT_MATERIAL_TYPES == ("report", "grouping")
