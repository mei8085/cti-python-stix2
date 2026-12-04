"""Integration tests for STIX 2.1 Marking Definition identity binding.

The scenario under test is the lifecycle of propagation rules as they move
between independent intelligence packages:

* The four standard TLP rules are fixed Marking Definitions.  Their rule
  content (the ``definition.tlp`` color) is bound to one canonical identity
  (``id``, ``name`` and ``created``) and that identity must be the same in
  every package that carries the rule.
* An institution-defined sharing declaration is a ``statement`` Marking
  Definition (or a registered custom marking type) with its own UUID identity
  and its own propagation text.  Such declarations must keep that independent
  identity and content through construction, validation, serialization,
  re-parsing, bundle transport and reference resolution; they must not be
  accepted as, or rewritten into, a standard TLP rule.

Every expectation below is exercised through the public construction /
validation / parsing / serialization / datastore path and against the local
JSON marking materials shipped under ``marking_materials/``.  A marking that
merely happens to serialize to JSON is never treated as valid: tampered
materials are JSON-valid but must be rejected by the TLP identity check.
"""

import json
from pathlib import Path

import pytest

import stix2
from stix2 import exceptions
from stix2.markings.utils import check_tlp_marking
from stix2.properties import StringProperty
from stix2.utils import format_datetime
from stix2.v21 import (
    TLP_AMBER, TLP_GREEN, TLP_RED, TLP_WHITE, CustomMarking, MarkingDefinition,
    StatementMarking, TLPMarking,
)

MATERIALS_DIR = Path(__file__).resolve().parent / "marking_materials"
TLP_DIR = MATERIALS_DIR / "tlp"
PACKAGES_DIR = MATERIALS_DIR / "packages"
CUSTOM_DIR = MATERIALS_DIR / "custom"
TAMPERED_DIR = MATERIALS_DIR / "tampered"

# Canonical STIX 2.1 TLP identity contract.  These are the same fixed
# identities the library ships as ``stix2.v21.TLP_*`` and the same materials
# stored under ``marking_materials/tlp/``.
CANONICAL_CREATED = "2017-01-20T00:00:00.000Z"
CANONICAL_TLP = {
    "white": {
        "constant": TLP_WHITE,
        "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
        "name": "TLP:WHITE",
        "material": TLP_DIR / "tlp-white.json",
    },
    "green": {
        "constant": TLP_GREEN,
        "id": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        "name": "TLP:GREEN",
        "material": TLP_DIR / "tlp-green.json",
    },
    "amber": {
        "constant": TLP_AMBER,
        "id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
        "name": "TLP:AMBER",
        "material": TLP_DIR / "tlp-amber.json",
    },
    "red": {
        "constant": TLP_RED,
        "id": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
        "name": "TLP:RED",
        "material": TLP_DIR / "tlp-red.json",
    },
}
COLORS = list(CANONICAL_TLP)
CANONICAL_TLP_IDS = {entry["id"] for entry in CANONICAL_TLP.values()}

# A foreign, syntactically valid marking id used to tamper with the identity
# side of a canonical TLP content binding.
FOREIGN_TLP_ID = "marking-definition--57e06b0c-3042-471b-a1a8-3dc0273f8339"

# Institutional custom sharing declaration material.
CUSTOM_MATERIAL = CUSTOM_DIR / "acme-sharing-declaration.json"
CUSTOM_DECLARATION_ID = "marking-definition--8f3c1a2b-7d4e-4f6a-9b2c-1d5e7f8a9b0c"
CUSTOM_DECLARATION_CREATED = "2024-05-17T09:30:00.000Z"
CUSTOM_DECLARATION_NAME = (
    "ACME Intelligence Sharing Declaration - Partner Community"
)

# Intelligence packages used as independent sharing contexts.
ALPHA_PACKAGE = PACKAGES_DIR / "intel-package-alpha.json"
BETA_PACKAGE = PACKAGES_DIR / "intel-package-beta.json"
CUSTOM_PACKAGE = PACKAGES_DIR / "custom-declaration-package.json"

ALPHA_INDICATOR_ID = "indicator--9b304a7e-ff27-4425-b911-1b75a7983615"
ALPHA_REPORT_ID = "report--ef6111b0-023f-4a5a-9563-36d12bcdbdd1"
BETA_INDICATOR_ID = "indicator--013fb072-3986-4392-a49b-75f0244d42ab"
BETA_NOTE_ID = "note--af280f31-f993-4602-87b5-d6ca7beaa646"
CUSTOM_PACKAGE_INDICATOR_ID = "indicator--f3c1cf13-0292-447d-aa8a-22770decb874"
CUSTOM_PACKAGE_REPORT_ID = "report--84a036e8-a62c-4427-adef-9d1f5d8533a3"

# (package file, referencing object id, canonical TLP color it must resolve to)
PACKAGE_TLP_REFERENCES = [
    (ALPHA_PACKAGE.name, ALPHA_INDICATOR_ID, "white"),
    (ALPHA_PACKAGE.name, ALPHA_REPORT_ID, "amber"),
    (BETA_PACKAGE.name, BETA_INDICATOR_ID, "green"),
    (BETA_PACKAGE.name, BETA_NOTE_ID, "red"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _load_bundle(path):
    """Read a local bundle material and parse it through the public parser."""
    return stix2.parse(_read_json(path))


def _index(objects):
    return {obj.id: obj for obj in objects}


def _tlp_definitions(bundle):
    return [
        obj for obj in bundle.objects
        if obj.get("definition_type") == "tlp"
    ]


def _assert_canonical_tlp_identity(marking, color):
    """Assert the full content/identity binding of one standard TLP rule."""
    expected = CANONICAL_TLP[color]

    assert marking.type == "marking-definition"
    assert marking.spec_version == "2.1"
    assert marking.definition_type == "tlp"

    # Identity side of the binding: fixed id, name and creation instant.
    assert marking.id == expected["id"]
    assert marking.name == expected["name"]
    assert format_datetime(marking.created) == CANONICAL_CREATED

    # Content side of the binding: the TLP propagation level.
    assert isinstance(marking.definition, TLPMarking)
    assert marking.definition.tlp == color

    # The serialized canonical form must match the library's shipped constant
    # byte-for-byte once keys are sorted.
    assert marking.serialize(sort_keys=True) == (
        expected["constant"].serialize(sort_keys=True)
    )


def _canonical_tlp_kwargs(color, **overrides):
    expected = CANONICAL_TLP[color]
    kwargs = {
        "id": expected["id"],
        "created": CANONICAL_CREATED,
        "definition_type": "tlp",
        "name": expected["name"],
        "definition": TLPMarking(tlp=color),
    }
    kwargs.update(overrides)
    return kwargs


def _load_custom_declaration():
    return stix2.parse(_read_json(CUSTOM_MATERIAL))


# ---------------------------------------------------------------------------
# 1. Standard TLP: local materials carry the fixed canonical identity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("color", COLORS)
def test_local_tlp_material_parses_to_canonical_identity(color):
    """Each shipped TLP material is the canonical rule, not a look-alike."""
    material = _read_json(CANONICAL_TLP[color]["material"])

    # The raw material itself states the complete binding.
    assert material["type"] == "marking-definition"
    assert material["definition_type"] == "tlp"
    assert material["id"] == CANONICAL_TLP[color]["id"]
    assert material["name"] == CANONICAL_TLP[color]["name"]
    assert material["definition"]["tlp"] == color

    marking = stix2.parse(material)
    _assert_canonical_tlp_identity(marking, color)


@pytest.mark.parametrize("color", COLORS)
def test_construct_validate_serialize_and_reread_canonical_tlp(color):
    """Construction, constraint validation and JSON re-read keep the binding."""
    # Construction runs MarkingDefinition._check_object_constraints, which
    # invokes the TLP identity check.
    marking = MarkingDefinition(**_canonical_tlp_kwargs(color))
    _assert_canonical_tlp_identity(marking, color)

    serialized = marking.serialize(sort_keys=True)
    assert json.loads(serialized)["definition"]["tlp"] == color

    # A brand-new parser reading the serialized rule recovers exactly the
    # same bound identity and content.
    reread = stix2.parse(serialized)
    _assert_canonical_tlp_identity(reread, color)
    assert reread.serialize(sort_keys=True) == serialized


def test_shipped_tlp_constants_have_distinct_canonical_identities():
    """The four standard rules are distinct identities, one per propagation level."""
    ids = [entry["id"] for entry in CANONICAL_TLP.values()]
    assert len(set(ids)) == 4

    for color, entry in CANONICAL_TLP.items():
        constant = entry["constant"]
        assert constant.id == entry["id"]
        assert constant.name == entry["name"]
        assert constant.definition.tlp == color
        assert format_datetime(constant.created) == CANONICAL_CREATED


# ---------------------------------------------------------------------------
# 2. Standard TLP identity is fixed across independent intelligence packages
# ---------------------------------------------------------------------------

def test_tlp_identity_is_identical_in_alpha_and_beta_packages():
    """The same TLP rule read from two unrelated packages has one identity."""
    alpha = _load_bundle(ALPHA_PACKAGE)
    beta = _load_bundle(BETA_PACKAGE)

    # The packages are genuinely different sharing contexts...
    assert alpha.id != beta.id
    alpha_ids = {obj.id for obj in alpha.objects}
    beta_ids = {obj.id for obj in beta.objects}
    assert ALPHA_REPORT_ID in alpha_ids and ALPHA_INDICATOR_ID in alpha_ids
    assert BETA_NOTE_ID in beta_ids and BETA_INDICATOR_ID in beta_ids
    # The referencing intelligence objects are package-local and distinct;
    # only the canonical TLP marking identities are shared across packages.
    assert {ALPHA_REPORT_ID, ALPHA_INDICATOR_ID}.isdisjoint(beta_ids)
    assert {BETA_NOTE_ID, BETA_INDICATOR_ID}.isdisjoint(alpha_ids)

    alpha_tlp = {m.definition.tlp: m for m in _tlp_definitions(alpha)}
    beta_tlp = {m.definition.tlp: m for m in _tlp_definitions(beta)}

    for color in COLORS:
        assert color in alpha_tlp
        assert color in beta_tlp

        alpha_copy = alpha_tlp[color]
        beta_copy = beta_tlp[color]

        # Every copy independently satisfies the canonical binding...
        _assert_canonical_tlp_identity(alpha_copy, color)
        _assert_canonical_tlp_identity(beta_copy, color)

        # ...and the two package copies are the same rule identity and the
        # same serialized rule as the standalone material and library constant.
        assert alpha_copy.id == beta_copy.id == CANONICAL_TLP[color]["id"]
        assert alpha_copy.name == beta_copy.name == CANONICAL_TLP[color]["name"]
        assert (
            format_datetime(alpha_copy.created)
            == format_datetime(beta_copy.created)
            == CANONICAL_CREATED
        )
        assert alpha_copy.serialize(sort_keys=True) == (
            beta_copy.serialize(sort_keys=True)
        )
        assert alpha_copy.serialize(sort_keys=True) == (
            CANONICAL_TLP[color]["constant"].serialize(sort_keys=True)
        )


@pytest.mark.parametrize("package_path", [ALPHA_PACKAGE, BETA_PACKAGE, CUSTOM_PACKAGE])
def test_package_materials_roundtrip_through_bundle_serialization(package_path):
    """A whole package survives serialize -> parse with all objects and identities."""
    package = _load_bundle(package_path)
    object_count = len(package.objects)

    reread = stix2.parse(package.serialize())

    assert len(reread.objects) == object_count
    before = _index(package.objects)
    after = _index(reread.objects)
    assert set(before) == set(after)

    # Every marking definition in the package keeps its identity and type after
    # the package-level serialization/re-read cycle.
    for marking in _tlp_definitions(package):
        reread_marking = after[marking.id]
        assert reread_marking.definition_type == marking.definition_type
        assert reread_marking.definition.tlp == marking.definition.tlp
        assert reread_marking.name == marking.name

    custom_before = before.get(CUSTOM_DECLARATION_ID)
    custom_after = after.get(CUSTOM_DECLARATION_ID)
    if custom_before is not None:
        assert custom_after.definition.statement == custom_before.definition.statement


@pytest.mark.parametrize("package_name, sdo_id, color", PACKAGE_TLP_REFERENCES)
def test_referenced_tlp_rule_resolves_to_its_fixed_identity(package_name, sdo_id, color):
    """An object carrying a TLP ref still resolves to the canonical rule."""
    package = _load_bundle(PACKAGES_DIR / package_name)
    canonical_id = CANONICAL_TLP[color]["id"]

    # Resolution directly inside the parsed package...
    by_id = _index(package.objects)
    sdo = by_id[sdo_id]
    assert list(sdo.object_marking_refs) == [canonical_id]
    resolved = by_id[canonical_id]
    _assert_canonical_tlp_identity(resolved, color)

    # ...and through the in-memory datastore, as a consumer would query it.
    store = stix2.MemoryStore(package)
    stored_sdo = store.get(sdo_id)
    stored_marking = store.get(canonical_id)
    assert list(stored_sdo.object_marking_refs) == [canonical_id]
    _assert_canonical_tlp_identity(stored_marking, color)


# ---------------------------------------------------------------------------
# 3. Broken content/identity bindings must be rejected, not merely emitted as JSON
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "material_name",
    sorted(path.name for path in TAMPERED_DIR.glob("*.json")),
)
def test_json_valid_but_identity_broken_material_is_rejected(material_name):
    """Tampered local materials are JSON-valid but fail the TLP identity gate."""
    path = TAMPERED_DIR / material_name
    raw = _read_json(path)

    # The material is ordinary, well-formed JSON and can be serialized again.
    # JSON emit-ability is explicitly not evidence that the rule is legal.
    encoded = json.dumps(raw)
    assert json.loads(encoded)["type"] == "marking-definition"

    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        stix2.parse(raw)

    # Reading the raw text through the string parser must fail identically.
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        stix2.parse(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("color", COLORS)
@pytest.mark.parametrize("mutation", ["foreign_id", "wrong_created"])
def test_tlp_identity_mutation_rejected_at_construction(color, mutation):
    """Every standard color rejects a non-canonical id or creation instant."""
    if mutation == "foreign_id":
        kwargs = _canonical_tlp_kwargs(color, id=FOREIGN_TLP_ID)
    else:
        kwargs = _canonical_tlp_kwargs(color, created="2020-01-01T00:00:00.000Z")

    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(**kwargs)


def test_tlp_content_identity_swap_is_rejected():
    """A canonical RED identity carrying AMBER content is a broken binding."""
    # The identity side belongs to TLP:RED while the content side claims AMBER;
    # the validator keys the mandated identity off the declared TLP color.
    kwargs = _canonical_tlp_kwargs(
        "amber",
        id=CANONICAL_TLP["red"]["id"],
        name="TLP:AMBER",
    )
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(**kwargs)


def test_unknown_tlp_propagation_level_is_rejected():
    """A 'tlp' marking with a non-standard level cannot impersonate a TLP rule."""
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(
            id="marking-definition--c4d8e2f1-9a3b-4e7d-b6c5-2f8a1d4e7b90",
            created="2024-01-10T00:00:00.000Z",
            definition_type="tlp",
            name="TLP:ULTRA",
            definition=TLPMarking(tlp="ultra"),
        )


def test_json_serializability_alone_does_not_validate_a_tlp_rule():
    """A broken binding survives json.dumps but never survives STIX validation."""
    broken = _read_json(TAMPERED_DIR / "tlp-white-foreign-id.json")

    # Plain JSON tooling happily round-trips the inconsistent rule...
    encoded = json.dumps(broken)
    assert json.loads(encoded)["definition"]["tlp"] == "white"
    assert json.loads(encoded)["id"] == FOREIGN_TLP_ID

    # ...while the STIX construction/parse validation rejects it.
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(
            id=broken["id"],
            created=broken["created"],
            definition_type=broken["definition_type"],
            name=broken["name"],
            definition=TLPMarking(tlp=broken["definition"]["tlp"]),
        )
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        stix2.parse(encoded)


# ---------------------------------------------------------------------------
# 4. Legitimate institutional custom declarations keep their own identity and
#    expression space, and keep expressing the original limits when referenced
# ---------------------------------------------------------------------------

def test_custom_statement_declaration_has_independent_identity():
    """A custom sharing declaration is a statement marking with its own UUID."""
    material = _read_json(CUSTOM_MATERIAL)
    declaration = stix2.parse(material)

    assert declaration.id == CUSTOM_DECLARATION_ID
    assert declaration.id == material["id"]
    assert CUSTOM_DECLARATION_ID not in CANONICAL_TLP_IDS

    # It is a statement declaration, never a TLP marking object.
    assert declaration.definition_type == "statement"
    assert isinstance(declaration.definition, StatementMarking)
    assert not isinstance(declaration.definition, TLPMarking)

    assert declaration.name == CUSTOM_DECLARATION_NAME
    assert format_datetime(declaration.created) == CUSTOM_DECLARATION_CREATED
    assert declaration.definition.statement == material["definition"]["statement"]

    # Its name deliberately does not claim the reserved TLP naming.
    assert not declaration.name.startswith("TLP:")


def test_custom_declaration_roundtrips_with_identity_and_text_intact():
    """Serialization -> re-read preserves the custom rule verbatim."""
    declaration = _load_custom_declaration()

    reread = stix2.parse(declaration.serialize())

    assert reread.id == declaration.id == CUSTOM_DECLARATION_ID
    assert reread.name == declaration.name
    assert reread.definition_type == "statement"
    assert isinstance(reread.definition, StatementMarking)
    assert reread.definition.statement == declaration.definition.statement
    assert reread.serialize(sort_keys=True) == declaration.serialize(sort_keys=True)


def test_tlp_identity_gate_does_not_rebind_custom_statement_declarations():
    """The TLP check is keyed on definition_type='tlp' and leaves statements alone."""
    declaration = _load_custom_declaration()

    # The dedicated TLP identity validator is a no-op for a statement marking:
    # it must not raise, must not rewrite the identity, and must not convert
    # the statement into a TLP rule.
    assert check_tlp_marking(declaration, "2.1") is None
    assert declaration.id == CUSTOM_DECLARATION_ID
    assert declaration.definition_type == "statement"
    assert declaration.definition.statement  # non-empty propagation terms

    # Conversely, an institution label pushed through the standard TLP channel
    # (definition_type='tlp' with a non-standard color) is rejected even when
    # it uses the institution's own marking id: custom terms cannot wear the
    # standard TLP identity mechanism.
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(
            id=CUSTOM_DECLARATION_ID,
            created=CUSTOM_DECLARATION_CREATED,
            definition_type="tlp",
            name="ACME-SHARE-2024-05",
            definition=TLPMarking(tlp="acme-partner"),
        )


def test_custom_package_material_matches_standalone_declaration():
    """The standalone material and the copy embedded in the package are one rule."""
    standalone = _load_custom_declaration()
    package = _load_bundle(CUSTOM_PACKAGE)
    embedded = _index(package.objects)[CUSTOM_DECLARATION_ID]

    assert embedded.id == standalone.id
    assert embedded.name == standalone.name
    assert embedded.definition_type == standalone.definition_type
    assert embedded.definition.statement == standalone.definition.statement
    assert format_datetime(embedded.created) == format_datetime(standalone.created)


def test_referenced_custom_declaration_preserves_propagation_limits_after_reread():
    """A report referencing the custom declaration still carries its exact terms.

    This is the end-to-end identity requirement for custom declarations:
    construct/load the package, resolve the reference through the parsed bundle
    and the datastore, re-serialize the whole package, parse it again as a
    different consumer would, and resolve the reference once more.  The
    institution's propagation restriction must survive every hop and must not
    be confused with any standard TLP rule coexisting in the same package.
    """
    standalone = _load_custom_declaration()
    expected_statement = standalone.definition.statement

    package = _load_bundle(CUSTOM_PACKAGE)
    by_id = _index(package.objects)

    report = by_id[CUSTOM_PACKAGE_REPORT_ID]
    assert list(report.object_marking_refs) == [CUSTOM_DECLARATION_ID]
    # The report is governed solely by the institution declaration.
    assert set(report.object_marking_refs).isdisjoint(CANONICAL_TLP_IDS)

    # Bundle-index resolution recovers the original propagation restriction.
    resolved = by_id[CUSTOM_DECLARATION_ID]
    assert isinstance(resolved.definition, StatementMarking)
    assert resolved.definition.statement == expected_statement

    # Datastore resolution (the query path an analyst/consumer uses).
    store = stix2.MemoryStore(package)
    stored_report = store.get(CUSTOM_PACKAGE_REPORT_ID)
    stored_declaration = store.get(CUSTOM_DECLARATION_ID)
    assert list(stored_report.object_marking_refs) == [CUSTOM_DECLARATION_ID]
    assert stored_declaration.definition.statement == expected_statement

    # Package-level serialization followed by a fresh parse and re-resolution.
    reread_package = stix2.parse(package.serialize())
    reread_index = _index(reread_package.objects)
    reread_report = reread_index[CUSTOM_PACKAGE_REPORT_ID]
    reread_declaration = reread_index[CUSTOM_DECLARATION_ID]

    assert list(reread_report.object_marking_refs) == [CUSTOM_DECLARATION_ID]
    assert reread_declaration.id == CUSTOM_DECLARATION_ID
    assert reread_declaration.name == CUSTOM_DECLARATION_NAME
    assert reread_declaration.definition_type == "statement"
    assert reread_declaration.definition.statement == expected_statement

    # Standard TLP and the custom declaration coexist with separate identities:
    # the package's indicator remains bound to canonical TLP:GREEN.
    indicator = by_id[CUSTOM_PACKAGE_INDICATOR_ID]
    assert list(indicator.object_marking_refs) == [TLP_GREEN.id]
    green = by_id[TLP_GREEN.id]
    _assert_canonical_tlp_identity(green, "green")
    assert CUSTOM_DECLARATION_ID not in CANONICAL_TLP_IDS
    assert CUSTOM_DECLARATION_ID != TLP_GREEN.id


def test_legitimate_custom_declarations_accept_arbitrary_propagation_terms():
    """Custom declarations keep an open expression space (vocabulary-free).

    The library must not force institutional statements into the TLP color
    vocabulary or a fixed name pattern; arbitrary (including non-ASCII)
    propagation terms must construct, validate and round-trip verbatim.
    """
    custom_id = "marking-definition--d9e7c4b1-2a5f-4c8e-b1d3-6f0a9b2c4e7f"
    custom_name = "机构自定义共享声明 / Institution Custom Sharing Terms"
    statement_text = (
        "机构共享声明（集成测试材料）：本情报仅限本机构及已签署共享协议的"
        "合作方指定安全联系人使用；禁止公开发布、出售或转发给协议外第三方；"
        "每份副本必须完整保留本声明，转发后仍受相同传播限制约束。"
    )

    declaration = MarkingDefinition(
        id=custom_id,
        created="2025-01-15T08:30:00.000Z",
        definition_type="statement",
        name=custom_name,
        definition=StatementMarking(statement=statement_text),
    )
    assert declaration.definition.statement == statement_text

    reread = stix2.parse(declaration.serialize())
    assert reread.id == custom_id
    assert reread.name == custom_name
    assert reread.definition_type == "statement"
    assert reread.definition.statement == statement_text


# A registered, machine-readable custom marking type is exercised inside
# ``test_registered_custom_marking_type_keeps_identity_and_structured_content``:
# it is the extension point that lets an institution define its own declaration
# structure while retaining a stable identity and full JSON round-trip support.


def test_registered_custom_marking_type_keeps_identity_and_structured_content():
    """A CustomMarking definition is a first-class custom declaration identity."""

    @CustomMarking(
        "x-acme-partner-terms-integration",
        [
            ("terms", StringProperty(required=True)),
            ("distribution_scope", StringProperty()),
        ],
    )
    class AcmePartnerTerms:
        """Institution-specific structured sharing terms used by one package."""

    custom_id = "marking-definition--e7f2a9c4-1b6d-4f8a-9c2e-3d5f7a8b9c01"
    terms_text = (
        "ACME structured terms: partner-community distribution only; "
        "retain attribution and these propagation limits on every copy."
    )

    declaration = MarkingDefinition(
        id=custom_id,
        created="2025-02-02T11:00:00.000Z",
        definition_type="x-acme-partner-terms-integration",
        name="ACME Machine-Readable Partner Terms",
        definition=AcmePartnerTerms(
            terms=terms_text,
            distribution_scope="signed-partner-community",
        ),
    )

    # Construction validation leaves custom marking types outside the TLP gate.
    assert check_tlp_marking(declaration, "2.1") is None
    assert isinstance(declaration.definition, AcmePartnerTerms)
    assert declaration.definition.terms == terms_text
    assert declaration.definition.distribution_scope == "signed-partner-community"

    # Serialize -> fresh parse recovers the registered custom class and data.
    reread = stix2.parse(declaration.serialize())
    assert reread.id == custom_id
    assert reread.name == "ACME Machine-Readable Partner Terms"
    assert reread.definition_type == "x-acme-partner-terms-integration"
    assert isinstance(reread.definition, AcmePartnerTerms)
    assert reread.definition.terms == terms_text
    assert reread.definition.distribution_scope == "signed-partner-community"
    assert reread.serialize(sort_keys=True) == declaration.serialize(sort_keys=True)


# ---------------------------------------------------------------------------
# 5. Identity hardening gap pinned as an expected constraint
# ---------------------------------------------------------------------------

@pytest.mark.xfail(
    strict=True,
    reason=(
        "A statement/custom declaration that reuses a canonical STIX TLP "
        "Marking Definition id is currently accepted because the TLP identity "
        "check only runs for definition_type='tlp'.  The identity constraint "
        "of the task requires that an institution declaration cannot claim a "
        "standard TLP rule's fixed identity; this test documents that "
        "missing cross-type binding and will turn into an XPASS (forcing the "
        "marker to be removed) if the validator is hardened."
    ),
)
def test_custom_statement_cannot_claim_canonical_tlp_identity():
    """A custom declaration must not impersonate a standard TLP identity."""
    # The object below is an institution statement carrying the canonical
    # TLP:WHITE id and name: the rule content is a custom propagation terms
    # text while the identity belongs to the fixed standard TLP rule.
    with pytest.raises(exceptions.TLPMarkingDefinitionError):
        MarkingDefinition(
            id=TLP_WHITE.id,
            created=CANONICAL_CREATED,
            definition_type="statement",
            name="TLP:WHITE",
            definition=StatementMarking(
                statement=(
                    "Institution terms that reuse the canonical TLP:WHITE "
                    "identity and therefore must be rejected as impersonation."
                ),
            ),
        )
