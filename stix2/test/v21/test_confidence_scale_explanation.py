import pytest

from stix2.confidence import scale_explanation as se
from stix2.confidence.scales import (
    admiralty_credibility_to_value, dni_to_value,
    value_to_admiralty_credibility, value_to_dni, value_to_wep, wep_to_value,
)

SCALE_PAIRS = [
    (source, target)
    for source in se.SCALES
    for target in se.SCALES
]


def _bands(scale):
    description = se.describe_scale(scale)
    return {
        level.label: (level.stix_value, level.value_range)
        for level in description.levels
    }


def test_supported_scales():
    assert se.SCALES == (se.ADMIRALTY, se.WEP, se.DNI)


@pytest.mark.parametrize("scale", se.SCALES)
def test_describe_scale_levels_match_live_functions(scale):
    """The explanation must be derived from the existing conversion
    functions, so every anchor and band reported here is the value the
    library actually produces."""
    description = se.describe_scale(scale)

    assert description.name == scale
    assert description.title
    assert len(description.levels) > 1

    to_value = {
        se.ADMIRALTY: admiralty_credibility_to_value,
        se.WEP: wep_to_value,
        se.DNI: dni_to_value,
    }[scale]
    from_value = {
        se.ADMIRALTY: value_to_admiralty_credibility,
        se.WEP: value_to_wep,
        se.DNI: value_to_dni,
    }[scale]

    for level in description.levels:
        # The anchor is exactly what the live *_to_value function returns.
        assert level.stix_value == to_value(level.label)
        assert level.numeric is True

        low, high = level.value_range
        assert 0 <= low <= level.stix_value <= high <= 100
        # Every value of the reported band maps back onto the same label.
        for value in range(low, high + 1):
            assert from_value(value) == level.label
        # Bands are maximal: adjacent values belong to another label.
        if low > 0:
            assert from_value(low - 1) != level.label
        if high < 100:
            assert from_value(high + 1) != level.label


def test_admiralty_non_numeric_level():
    description = se.describe_scale(se.ADMIRALTY)
    assert len(description.non_numeric_levels) == 1
    non_numeric = description.non_numeric_levels[0]
    assert non_numeric.label == "6 - Truth cannot be judged"
    assert "cannot be judged" in non_numeric.reason

    # The explanation does not invent a value: the live function raises.
    with pytest.raises(ValueError):
        admiralty_credibility_to_value(non_numeric.label)


def test_wep_and_dni_have_no_non_numeric_levels():
    assert se.describe_scale(se.WEP).non_numeric_levels == ()
    assert se.describe_scale(se.DNI).non_numeric_levels == ()


@pytest.mark.parametrize("scale", ["bogus", "WEP", "", 3])
def test_describe_scale_rejects_unknown_scale(scale):
    with pytest.raises(ValueError):
        se.describe_scale(scale)


@pytest.mark.parametrize("source,target", SCALE_PAIRS)
def test_explain_conversion_trace_matches_live_conversion(source, target):
    explanation = se.explain_conversion(source, target)
    description = se.describe_scale(source)

    to_value = {
        se.ADMIRALTY: admiralty_credibility_to_value,
        se.WEP: wep_to_value,
        se.DNI: dni_to_value,
    }[source]
    from_value = {
        se.ADMIRALTY: value_to_admiralty_credibility,
        se.WEP: value_to_wep,
        se.DNI: value_to_dni,
    }[target]

    assert len(explanation.steps) == len(description.levels)
    assert explanation.source_scale == source
    assert explanation.target_scale == target

    for step, level in zip(explanation.steps, description.levels):
        # source level -> STIX intermediate -> target level, recomputed live
        assert step.source_label == level.label
        assert step.stix_value == to_value(level.label)
        assert step.target_label == from_value(step.stix_value)

        low, high = step.target_value_range
        assert low <= step.stix_value <= high
        # The band really maps to the reported target label.
        for probe in (low, high):
            assert from_value(probe) == step.target_label

        # Coverage is computed against source anchors.
        for covered_label in step.source_levels_covered:
            covered_anchor = to_value(covered_label)
            assert low <= covered_anchor <= high


@pytest.mark.parametrize("source,target", SCALE_PAIRS)
def test_conversion_is_always_marked_lossy_never_reversible(source, target):
    explanation = se.explain_conversion(source, target)
    assert explanation.steps
    for step in explanation.steps:
        assert step.lossy is True
        assert isinstance(step.round_trip_stable, bool)
    assert "lossy" in explanation.note
    assert "not be described as reversible" in explanation.note


def test_wep_to_admiralty_collisions_are_exposed():
    explanation = se.explain_conversion(se.WEP, se.ADMIRALTY)
    collision_steps = {
        step.target_label: step.source_levels_covered
        for step in explanation.steps
        if len(step.source_levels_covered) > 1
    }
    # WEP Certain (100) and Highly likely (90) both land in the 80-100 band.
    assert collision_steps["1 - Confirmed by other sources"] == (
        "Certain",
        "Highly likely/Almost Certain",
    )
    # WEP Highly Unlikely (10) and Impossible (0) both land in the 0-19 band.
    assert collision_steps["5 - Improbable"] == (
        "Highly Unlikely/Almost Certainly Not",
        "Impossible",
    )


def test_dni_to_wep_collisions_are_exposed():
    explanation = se.explain_conversion(se.DNI, se.WEP)
    collision_steps = {
        step.target_label: step.source_levels_covered
        for step in explanation.steps
        if len(step.source_levels_covered) > 1
    }
    assert collision_steps["Highly likely/Almost Certain"] == (
        "Almost Certain / Nearly Certain",
        "Very Likely / Highly Probable",
    )
    assert collision_steps["Highly Unlikely/Almost Certainly Not"] == (
        "Very Unlikely / Highly Improbable",
        "Almost No Chance / Remote",
    )


def test_round_trip_stability_matches_anchor_behaviour():
    # WEP Certain -> DNI: 100 lands in 90-100, whose anchor 95 maps back to a
    # different WEP label, so this anchor is not round-trip stable.
    wep_dni = se.explain_conversion(se.WEP, se.DNI)
    certain = next(s for s in wep_dni.steps if s.source_label == "Certain")
    assert certain.round_trip_stable is False

    # WEP Even Chance (50) -> DNI band 40-59 anchored at 50, which maps back
    # to Even Chance: stable for this anchor.
    even_chance = next(
        s for s in wep_dni.steps if s.source_label == "Even Chance"
    )
    assert even_chance.round_trip_stable is True


def test_admiralty_non_numeric_judgement_is_carried_into_explanations():
    for target in (se.WEP, se.DNI, se.ADMIRALTY):
        explanation = se.explain_conversion(se.ADMIRALTY, target)
        assert len(explanation.non_numeric) == 1
        assert (
            explanation.non_numeric[0].label
            == "6 - Truth cannot be judged"
        )
        # No numeric step claims to represent level 6.
        assert all(
            step.source_label != "6 - Truth cannot be judged"
            for step in explanation.steps
        )


def test_wep_deviation_is_reported_but_live_behaviour_is_unchanged():
    # The deviation is surfaced explicitly ...
    deviations = se.scale_deviations(se.WEP)
    implementation_deviations = [d for d in deviations if d.kind == "implementation"]
    assert len(implementation_deviations) == 1
    deviation = implementation_deviations[0]
    assert "20" in deviation.normative
    assert "30" in deviation.implemented

    # ... while the existing conversion function keeps returning 30.
    assert wep_to_value("Unlikely/Probably Not") == 30


def test_deviation_filtering():
    assert len(se.scale_deviations()) >= 2
    assert se.scale_deviations(se.DNI) == ()
    assert se.scale_deviations(se.ADMIRALTY) == ()
    assert all(d.scale == se.WEP for d in se.scale_deviations(se.WEP))
    with pytest.raises(ValueError):
        se.scale_deviations("bogus")


def test_render_explanation_contains_full_trace_and_warnings():
    rendered = se.render_explanation(
        se.explain_conversion(se.ADMIRALTY, se.WEP),
    )
    assert "Admiralty" in rendered
    assert "STIX" in rendered
    assert "6 - Truth cannot be judged" in rendered
    assert "lossy" in rendered
    # The deviation section is present because WEP is the target.
    assert "Normative-vs-implementation deviations" in rendered


def test_render_explanation_collision_text():
    rendered = se.render_explanation(
        se.explain_conversion(se.WEP, se.ADMIRALTY),
    )
    assert "Precision loss" in rendered


def test_render_deviations():
    rendered = se.render_deviations()
    assert "[implementation]" in rendered
    assert "[documentation]" in rendered
    assert "wep_to_value" in rendered
    assert se.render_deviations(se.DNI).startswith("No documented deviations")


def test_descriptions_are_cached_and_stable():
    first = se.describe_scale(se.DNI)
    second = se.describe_scale(se.DNI)
    assert first is second
