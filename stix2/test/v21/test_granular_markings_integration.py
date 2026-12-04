"""Integration tests for STIX 2.1 granular markings.

These tests exercise the analyst-facing workflow of applying and managing
propagation restrictions on a single intelligence Report, end to end:

* marking queries expressed through the STIX selector hierarchy (exact
  selectors, ``inherited`` ancestor markings and ``descendants`` child
  markings);
* granular marking removal as a local revocation that must not relax any
  restriction which was not selected;
* the new object version emitted by every mutating operation, while the
  previously shared version remains untouched and can still be audited.

All expectations are derived from the STIX 2.1 selector/marking semantics and
from the documented markings API contract, rather than from the concrete
values returned by the current implementation.
"""

import pytest

from stix2 import markings
from stix2.exceptions import MarkingNotFoundError
from stix2.v21 import Report

from .constants import (
    CAMPAIGN_ID, IDENTITY_ID, INDICATOR_ID, MARKING_IDS, MARKING_LANGS,
)

# Local intelligence material: identifiers of the restriction policies an
# analyst may attach to the different fields of a shared report.
TLP_WHITE_MARKING = MARKING_IDS[0]
AMBER_MARKING = MARKING_IDS[1]
RED_MARKING = MARKING_IDS[2]
GREEN_MARKING = MARKING_IDS[3]
SPANISH_LANG = MARKING_LANGS[1]

REPORT_KWARGS = dict(
    created_by_ref=IDENTITY_ID,
    created="2016-04-06T20:03:00.000Z",
    modified="2016-04-06T20:03:00.000Z",
    name="FinSector Threat Intelligence Weekly",
    description=(
        "Analysis of intrusion campaigns targeting the financial "
        "services sector."
    ),
    report_types=["campaign", "threat-actor"],
    published="2016-04-06T20:03:00.000Z",
    object_refs=[INDICATOR_ID, CAMPAIGN_ID],
)

# Selector hierarchy used throughout the tests:
#
#   report_types            (list property, marked at the list level)
#   ├── report_types.[0]    (leaf element, carrying its own stricter marking)
#   └── report_types.[1]    (leaf element, only ever covered via inheritance)
#
# plus two sibling, independently marked properties: ``description`` and
# ``name``.
PARENT_SELECTOR = "report_types"
MARKED_LEAF_SELECTOR = "report_types.[0]"
UNMARKED_LEAF_SELECTOR = "report_types.[1]"


def _build_restricted_report():
    """Build a report whose fields carry distinct propagation restrictions."""
    return Report(
        granular_markings=[
            {
                "marking_ref": TLP_WHITE_MARKING,
                "selectors": ["description"],
            },
            {
                "marking_ref": AMBER_MARKING,
                "selectors": [PARENT_SELECTOR],
            },
            {
                "marking_ref": RED_MARKING,
                "selectors": [MARKED_LEAF_SELECTOR],
            },
            {
                "lang": SPANISH_LANG,
                "selectors": ["name"],
            },
        ],
        **REPORT_KWARGS
    )


def test_report_selector_hierarchy_is_marked_as_structured():
    """Each selector resolves to exactly the markings attached at that level."""
    report = _build_restricted_report()

    # Explicit, same-level selectors must only return markings declared on
    # that exact property; ancestor and descendant markings are excluded by
    # default.
    assert set(markings.get_markings(report, "description")) == {
        TLP_WHITE_MARKING,
    }
    assert set(markings.get_markings(report, "name")) == {SPANISH_LANG}
    assert set(markings.get_markings(report, PARENT_SELECTOR)) == {
        AMBER_MARKING,
    }
    assert set(markings.get_markings(report, MARKED_LEAF_SELECTOR)) == {
        RED_MARKING,
    }

    # A leaf element with no marking of its own is not marked by default.
    assert markings.get_markings(report, UNMARKED_LEAF_SELECTOR) == []


def test_inherited_option_walks_up_the_selector_hierarchy():
    """``inherited=True`` adds markings placed on ancestor selectors only."""
    report = _build_restricted_report()

    # The marked leaf inherits the list-level AMBER restriction in addition
    # to keeping its own explicit RED restriction.
    inherited_leaf = markings.get_markings(
        report, MARKED_LEAF_SELECTOR, inherited=True,
    )
    assert set(inherited_leaf) == {RED_MARKING, AMBER_MARKING}

    # The unmarked sibling leaf is covered solely through inheritance.
    inherited_sibling = markings.get_markings(
        report, UNMARKED_LEAF_SELECTOR, inherited=True,
    )
    assert set(inherited_sibling) == {AMBER_MARKING}

    # Inheritance looks upward, never downward: querying the list property
    # with inherited=True must not pull in the RED marking attached to one of
    # its elements.
    inherited_parent = markings.get_markings(
        report, PARENT_SELECTOR, inherited=True,
    )
    assert set(inherited_parent) == {AMBER_MARKING}

    # is_marked honours the same upward direction for markings reachable
    # through inheritance.
    assert markings.is_marked(
        report, [AMBER_MARKING], UNMARKED_LEAF_SELECTOR, inherited=True,
    )
    assert markings.is_marked(
        report, [AMBER_MARKING], PARENT_SELECTOR, inherited=True,
    )


def test_descendants_option_walks_down_the_selector_hierarchy():
    """``descendants=True`` adds markings placed on descendant selectors only."""
    report = _build_restricted_report()

    # Querying the list property downward collects both its own AMBER
    # restriction and the RED restriction attached to its first element.
    descendants_parent = markings.get_markings(
        report, PARENT_SELECTOR, descendants=True,
    )
    assert set(descendants_parent) == {AMBER_MARKING, RED_MARKING}

    # A leaf has no descendants: the option cannot introduce markings from
    # ancestor or sibling selectors.
    assert set(
        markings.get_markings(report, MARKED_LEAF_SELECTOR, descendants=True),
    ) == {RED_MARKING}
    assert markings.get_markings(
        report, UNMARKED_LEAF_SELECTOR, descendants=True,
    ) == []

    # The downward direction must not surface markings on unrelated sibling
    # properties of the report.
    all_from_parent = markings.get_markings(
        report, PARENT_SELECTOR, descendants=True,
    )
    assert TLP_WHITE_MARKING not in all_from_parent
    assert SPANISH_LANG not in all_from_parent

    # is_marked honours the same downward direction.
    assert markings.is_marked(
        report, [RED_MARKING], PARENT_SELECTOR, descendants=True,
    )
    assert not markings.is_marked(
        report, [RED_MARKING], UNMARKED_LEAF_SELECTOR, descendants=True,
    )


def test_inherited_and_descendants_express_opposite_directions():
    """The two flags must never be interchangeable on an asymmetric hierarchy."""
    report = _build_restricted_report()

    # From the marked leaf: only inheritance can reach the list-level mark.
    assert AMBER_MARKING in markings.get_markings(
        report, MARKED_LEAF_SELECTOR, inherited=True,
    )
    assert AMBER_MARKING not in markings.get_markings(
        report, MARKED_LEAF_SELECTOR, descendants=True,
    )

    # From the list property: only descendants can reach the element-level
    # mark.
    assert RED_MARKING in markings.get_markings(
        report, PARENT_SELECTOR, descendants=True,
    )
    assert RED_MARKING not in markings.get_markings(
        report, PARENT_SELECTOR, inherited=True,
    )

    # With both flags set the effective scope from the leaf covers its own
    # marking plus every ancestor marking, but not its sibling's markings.
    both = markings.get_markings(
        report, MARKED_LEAF_SELECTOR, inherited=True, descendants=True,
    )
    assert set(both) == {RED_MARKING, AMBER_MARKING}


@pytest.mark.xfail(
    strict=True,
    reason=(
        "is_marked reports True whenever a selector matches, even if the "
        "requested marking only exists on a descendant selector; the "
        "inherited direction must not surface descendant markings. "
        "get_markings already implements the correct directional scope."
    ),
)
def test_is_marked_does_not_treat_descendant_marking_as_inherited():
    """Spec-expected upward scope of ``is_marked`` with an explicit marking.

    Querying the list property with ``inherited=True`` asks for markings on
    the property itself or on its ancestors, never on its child elements. A
    marking that exists solely on ``report_types.[0]`` therefore must not be
    reported as an inherited marking of ``report_types``.
    """
    report = _build_restricted_report()

    assert not markings.is_marked(
        report, [RED_MARKING], PARENT_SELECTOR, inherited=True,
    )
    # The same marking is legitimately visible through the descendants flag.
    assert markings.is_marked(
        report, [RED_MARKING], PARENT_SELECTOR, descendants=True,
    )
    # And get_markings, the primary query entry point, applies the scope
    # correctly in both directions.
    assert RED_MARKING not in markings.get_markings(
        report, PARENT_SELECTOR, inherited=True,
    )
    assert RED_MARKING in markings.get_markings(
        report, PARENT_SELECTOR, descendants=True,
    )


def test_marking_ref_and_lang_filters_keep_marking_kinds_separate():
    """Marking-definition and language markings can be queried independently."""
    report = _build_restricted_report()
    # Give description a language marking alongside its marking-definition.
    bilingual = markings.add_markings(report, SPANISH_LANG, "description")

    all_markings = markings.get_markings(bilingual, "description")
    assert set(all_markings) == {TLP_WHITE_MARKING, SPANISH_LANG}

    assert set(
        markings.get_markings(bilingual, "description", lang=False),
    ) == {TLP_WHITE_MARKING}
    assert set(
        markings.get_markings(bilingual, "description", marking_ref=False),
    ) == {SPANISH_LANG}


def test_remove_marking_is_a_local_revocation():
    """Removing one marking only relaxes the selected (marking, selector) pair."""
    report_v1 = _build_restricted_report()

    report_v2 = markings.remove_markings(
        report_v1, RED_MARKING, MARKED_LEAF_SELECTOR,
    )

    # The selected restriction is gone at the leaf...
    assert markings.get_markings(report_v2, MARKED_LEAF_SELECTOR) == []
    assert not markings.is_marked(
        report_v2, [RED_MARKING], MARKED_LEAF_SELECTOR,
    )

    # ...but every restriction that was not selected remains in force.
    assert set(
        markings.get_markings(
            report_v2, MARKED_LEAF_SELECTOR, inherited=True,
        ),
    ) == {AMBER_MARKING}
    assert set(markings.get_markings(report_v2, PARENT_SELECTOR)) == {
        AMBER_MARKING,
    }
    assert set(markings.get_markings(report_v2, "description")) == {
        TLP_WHITE_MARKING,
    }
    assert set(markings.get_markings(report_v2, "name")) == {SPANISH_LANG}

    # The downward view from the list property no longer contains the revoked
    # marking, yet still contains the list-level one.
    assert set(
        markings.get_markings(report_v2, PARENT_SELECTOR, descendants=True),
    ) == {AMBER_MARKING}


def test_remove_marking_does_not_touch_compressed_sibling_selectors():
    """A shared marking on several selectors is revoked on one, kept on others."""
    report_v1 = _build_restricted_report()
    # The same RED restriction is applied to two additional properties, so
    # the library compresses them into one multi-selector granular marking.
    expanded = markings.add_markings(
        report_v1, RED_MARKING, ["name", "description"],
    )

    report_v2 = markings.remove_markings(expanded, RED_MARKING, "name")

    # The revocation is scoped to ``name``; the other selectors keep RED.
    assert RED_MARKING not in markings.get_markings(report_v2, "name")
    assert RED_MARKING in markings.get_markings(report_v2, "description")
    assert RED_MARKING in markings.get_markings(
        report_v2, MARKED_LEAF_SELECTOR,
    )
    # The pre-existing language marking on name was not selected and stays.
    assert set(markings.get_markings(report_v2, "name")) == {SPANISH_LANG}


def test_removing_unknown_marking_pair_fails_without_relaxing_anything():
    """A failed revocation must not alter any existing restriction."""
    report_v1 = _build_restricted_report()

    # GREEN was never applied, and RED does not sit on the list property.
    with pytest.raises(MarkingNotFoundError):
        markings.remove_markings(report_v1, GREEN_MARKING, "description")
    with pytest.raises(MarkingNotFoundError):
        markings.remove_markings(report_v1, RED_MARKING, PARENT_SELECTOR)

    # Re-revoking an already revoked pair fails as well.
    report_v2 = markings.remove_markings(
        report_v1, RED_MARKING, MARKED_LEAF_SELECTOR,
    )
    with pytest.raises(MarkingNotFoundError):
        markings.remove_markings(report_v2, RED_MARKING, MARKED_LEAF_SELECTOR)

    # The object handed to the failed operation is still fully restricted.
    assert set(markings.get_markings(report_v1, MARKED_LEAF_SELECTOR)) == {
        RED_MARKING,
    }
    assert set(markings.get_markings(report_v1, PARENT_SELECTOR)) == {
        AMBER_MARKING,
    }


def test_marking_operations_emit_new_versions_and_preserve_audit_history():
    """Mutations return versioned copies; the shared old version stays intact."""
    report_v1 = _build_restricted_report()
    v1_modified = report_v1.modified

    report_v2 = markings.remove_markings(
        report_v1, RED_MARKING, MARKED_LEAF_SELECTOR,
    )
    report_v3 = markings.remove_markings(
        report_v2, AMBER_MARKING, PARENT_SELECTOR,
    )

    # Every mutation yields a distinct version of the same object, with a
    # strictly later ``modified`` timestamp and an unchanged ``created``.
    assert report_v1.id == report_v2.id == report_v3.id
    assert report_v1.created == report_v2.created == report_v3.created
    assert report_v1.modified == v1_modified
    assert report_v2.modified > report_v1.modified
    assert report_v3.modified > report_v2.modified

    # The older versions are untouched and remain usable for audit.
    assert set(markings.get_markings(report_v1, MARKED_LEAF_SELECTOR)) == {
        RED_MARKING,
    }
    assert set(markings.get_markings(report_v2, MARKED_LEAF_SELECTOR)) == set()
    assert set(
        markings.get_markings(report_v2, PARENT_SELECTOR),
    ) == {AMBER_MARKING}
    assert set(markings.get_markings(report_v3, PARENT_SELECTOR)) == set()

    # Restrictions on properties never involved in the workflow survive all
    # versions.
    for version in (report_v1, report_v2, report_v3):
        assert set(markings.get_markings(version, "description")) == {
            TLP_WHITE_MARKING,
        }
        assert set(markings.get_markings(version, "name")) == {SPANISH_LANG}


def test_full_lifecycle_query_revoke_and_serialize_new_version():
    """The complete analyst flow from a marked report down to serialized output."""
    report_v1 = _build_restricted_report()

    # 1. Before revocation, the strictest effective scope on the leaf
    #    combines its own marking with the inherited list-level marking.
    assert set(
        markings.get_markings(
            report_v1, MARKED_LEAF_SELECTOR, inherited=True,
        ),
    ) == {RED_MARKING, AMBER_MARKING}

    # 2. The analyst locally revokes the RED restriction on that leaf only.
    report_v2 = markings.remove_markings(
        report_v1, RED_MARKING, MARKED_LEAF_SELECTOR,
    )

    # 3. The new serialized version must still be a well-formed report whose
    #    remaining granular markings carry valid selectors and whose revoked
    #    pair is absent, while the old version's serialization keeps it.
    serialized_v2 = report_v2.serialize()
    assert RED_MARKING not in serialized_v2
    assert AMBER_MARKING in serialized_v2
    assert TLP_WHITE_MARKING in serialized_v2
    assert SPANISH_LANG in serialized_v2
    assert MARKED_LEAF_SELECTOR not in serialized_v2

    serialized_v1 = report_v1.serialize()
    assert RED_MARKING in serialized_v1
    assert MARKED_LEAF_SELECTOR in serialized_v1

    # 4. The surviving markings on the new version are still queryable in
    #    both directions and continue to protect their fields.
    assert set(
        markings.get_markings(
            report_v2, MARKED_LEAF_SELECTOR, inherited=True,
        ),
    ) == {AMBER_MARKING}
    assert set(
        markings.get_markings(report_v2, PARENT_SELECTOR, descendants=True),
    ) == {AMBER_MARKING}
    assert report_v2.modified > report_v1.modified


def test_object_methods_match_module_level_markings_api():
    """The SDO methods expose the same selector semantics as the module API."""
    report = _build_restricted_report()

    assert set(report.get_markings(MARKED_LEAF_SELECTOR)) == {RED_MARKING}
    assert set(
        report.get_markings(MARKED_LEAF_SELECTOR, inherited=True),
    ) == {RED_MARKING, AMBER_MARKING}
    assert set(
        report.get_markings(PARENT_SELECTOR, descendants=True),
    ) == {AMBER_MARKING, RED_MARKING}

    revoked = report.remove_markings(RED_MARKING, MARKED_LEAF_SELECTOR)
    assert revoked.get_markings(MARKED_LEAF_SELECTOR) == []
    # The method call is non-destructive for the object it was called on.
    assert set(report.get_markings(MARKED_LEAF_SELECTOR)) == {RED_MARKING}
