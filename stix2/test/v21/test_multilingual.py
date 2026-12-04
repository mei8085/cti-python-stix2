# -*- coding: utf-8 -*-

import json

import pytest

import stix2
import stix2.multilingual
from stix2.multilingual import (
    MISSING_OBJECT_MODIFIED, NO_MATCHING_VERSION, LanguageView,
    get_language_view, get_language_views,
)

CAMPAIGN_ID = "campaign--12a111f0-b824-4baf-a224-83b80237a094"
IDENTITY_ID = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"

V1_MODIFIED = "2017-02-08T21:31:22.007Z"
V2_MODIFIED = "2017-03-01T00:00:00.000Z"
UNKNOWN_MODIFIED = "2016-01-01T00:00:00.000Z"


def _campaign_v1(**kwargs):
    props = dict(
        id=CAMPAIGN_ID,
        lang="en",
        created=V1_MODIFIED,
        modified=V1_MODIFIED,
        name="Bank Attack",
        description="Original description of the bank attack",
        created_by_ref=IDENTITY_ID,
    )
    props.update(kwargs)
    return stix2.v21.Campaign(**props)


def _campaign_v2(**kwargs):
    props = dict(
        id=CAMPAIGN_ID,
        lang="en",
        created=V1_MODIFIED,
        modified=V2_MODIFIED,
        name="Bank Attack",
        description="Revised description of the bank attack",
        created_by_ref=IDENTITY_ID,
    )
    props.update(kwargs)
    return stix2.v21.Campaign(**props)


def _language_content(contents, object_modified=None, **kwargs):
    props = dict(
        object_ref=CAMPAIGN_ID,
        contents=contents,
    )
    if object_modified is not None:
        props["object_modified"] = object_modified
    props.update(kwargs)
    return stix2.v21.LanguageContent(**props)


def test_view_replaces_only_provided_content():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert view.is_translated
    assert view.is_latest_version
    # content the translation provides comes from the translation
    assert view["name"] == "Bank Angriff"
    assert view.name == "Bank Angriff"
    # everything else comes from the corresponding original version
    assert view["description"] == "Original description of the bank attack"
    assert view["created_by_ref"] == IDENTITY_ID
    assert view["id"] == CAMPAIGN_ID
    assert view["modified"] == stix2.utils.parse_into_datetime(V1_MODIFIED)


def test_view_anchored_to_declared_version_not_latest():
    """The translation declares v1; the object has since been revised to
    v2.  The view must reflect v1's facts, not the latest material."""
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _campaign_v2(),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert view.is_translated
    assert not view.is_latest_version
    assert view.base_object["modified"] == stix2.utils.parse_into_datetime(V1_MODIFIED)
    assert view["name"] == "Bank Angriff"
    # the untranslated remainder comes from v1, the version the
    # translation was written against - not from the latest version
    assert view["description"] == "Original description of the bank attack"


def test_view_uses_newest_version_with_usable_translation():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _campaign_v2(),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
        ),
        _language_content(
            {"de": {"name": "Bank Angriff 2", "description": "Überarbeitete Beschreibung"}},
            object_modified=V2_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert view.is_latest_version
    assert view["name"] == "Bank Angriff 2"
    assert view["description"] == "Überarbeitete Beschreibung"
    assert len(view.translations) == 1


def test_unmatched_version_is_reported_not_applied_to_latest():
    """A translation whose declared revision matches no stored version
    must surface as an association failure and must not be layered onto
    the latest material."""
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _campaign_v2(),
        _language_content(
            {"de": {"name": "Veralteter Angriff"}},
            object_modified=UNKNOWN_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    # the failed translation is visible as an association failure
    assert len(view.unmatched_translations) == 1
    failure = view.unmatched_translations[0]
    assert failure.reason == NO_MATCHING_VERSION
    assert failure.object_ref == CAMPAIGN_ID
    # its content is not applied to the latest version
    assert not view.is_translated
    assert view["name"] == "Bank Attack"
    assert view["description"] == "Revised description of the bank attack"


def test_missing_object_modified_is_reported_not_applied():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content({"de": {"name": "Bank Angriff"}}),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert len(view.unmatched_translations) == 1
    assert view.unmatched_translations[0].reason == MISSING_OBJECT_MODIFIED
    assert not view.is_translated
    assert view["name"] == "Bank Attack"


def test_translation_for_other_language_is_ignored():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {"fr": {"name": "Attaque de la banque"}},
            object_modified=V1_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert not view.is_translated
    assert not view.unmatched_translations
    assert view["name"] == "Bank Attack"


def test_view_preserves_provenance_and_markings_of_both():
    granular = {
        "marking_ref": stix2.v21.TLP_GREEN.id,
        "selectors": ["contents"],
    }
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(object_marking_refs=[stix2.v21.TLP_GREEN.id]),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
            created_by_ref=IDENTITY_ID,
            object_marking_refs=[stix2.v21.TLP_AMBER.id],
            granular_markings=[granular],
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    # provenance of the original intelligence is preserved
    assert view["created_by_ref"] == IDENTITY_ID
    # sharing restrictions of both the original and the translation apply
    assert set(view["object_marking_refs"]) == {
        stix2.v21.TLP_GREEN.id,
        stix2.v21.TLP_AMBER.id,
    }
    assert len(view["granular_markings"]) == 1
    assert view["granular_markings"][0]["marking_ref"] == stix2.v21.TLP_GREEN.id
    # the translation itself (and its own provenance) remains accessible
    assert view.translations[0]["created_by_ref"] == IDENTITY_ID


def test_view_does_not_modify_stored_objects():
    store = stix2.MemoryStore()
    campaign = _campaign_v1(object_marking_refs=[stix2.v21.TLP_GREEN.id])
    store.add([
        campaign,
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
            object_marking_refs=[stix2.v21.TLP_AMBER.id],
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")
    assert view["name"] == "Bank Angriff"

    # the stored object is untouched by the view
    stored = store.get(CAMPAIGN_ID)
    assert stored["name"] == "Bank Attack"
    assert stored["object_marking_refs"] == [stix2.v21.TLP_GREEN.id]

    # the view itself is read-only
    with pytest.raises(AttributeError):
        view.name = "changed"
    with pytest.raises(TypeError):
        view["name"] = "changed"


def test_existing_per_object_interface_still_works():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _campaign_v2(),
        _language_content(
            {"de": {"name": "Bank Angriff 2"}},
            object_modified=V2_MODIFIED,
        ),
    ])

    # get() still returns the latest version of the object itself
    latest = store.get(CAMPAIGN_ID)
    assert latest["modified"] == stix2.utils.parse_into_datetime(V2_MODIFIED)
    assert latest["name"] == "Bank Attack"

    # all_versions() and query() are unaffected
    assert len(store.all_versions(CAMPAIGN_ID)) == 2
    assert len(store.query([stix2.Filter("type", "=", "language-content")])) == 1


def test_view_mapping_interface():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    assert isinstance(view, LanguageView)
    assert "name" in view
    assert "description" in view
    assert "nonexistent" not in view
    assert view.get("nonexistent") is None
    assert view.get("nonexistent", "fallback") == "fallback"
    assert len(view) == len(set(iter(view)))
    assert "name" in list(view)

    with pytest.raises(KeyError):
        view["nonexistent"]
    with pytest.raises(AttributeError):
        view.nonexistent


def test_view_serialize():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {"de": {"name": "Bank Angriff"}},
            object_modified=V1_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")
    serialized = json.loads(view.serialize())

    assert serialized["name"] == "Bank Angriff"
    assert serialized["description"] == "Original description of the bank attack"
    assert serialized["modified"] == V1_MODIFIED


def test_get_language_views_for_all_languages():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {
                "de": {"name": "Bank Angriff"},
                "fr": {"name": "Attaque de la banque"},
            },
            object_modified=V1_MODIFIED,
        ),
    ])

    views = get_language_views(store, CAMPAIGN_ID)

    assert sorted(views) == ["de", "fr"]
    assert views["de"]["name"] == "Bank Angriff"
    assert views["fr"]["name"] == "Attaque de la banque"
    # and via the store convenience method
    assert store.get_language_views(CAMPAIGN_ID)["de"]["name"] == "Bank Angriff"


def test_unknown_object_returns_none():
    store = stix2.MemoryStore()
    assert get_language_view(store, CAMPAIGN_ID, "de") is None


def test_multiple_translations_newest_wins_per_property():
    store = stix2.MemoryStore()
    store.add([
        _campaign_v1(),
        _language_content(
            {"de": {"name": "Bank Angriff", "description": "Alte Beschreibung"}},
            object_modified=V1_MODIFIED,
            created=V1_MODIFIED,
            modified=V1_MODIFIED,
        ),
        _language_content(
            {"de": {"description": "Neue Beschreibung"}},
            object_modified=V1_MODIFIED,
            created=V1_MODIFIED,
            modified=V2_MODIFIED,
        ),
    ])

    view = store.get_language_view(CAMPAIGN_ID, "de")

    # both translations apply to the same version; the newer one wins
    # for the properties it provides
    assert view["name"] == "Bank Angriff"
    assert view["description"] == "Neue Beschreibung"
    assert len(view.translations) == 2
