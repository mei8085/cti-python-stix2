# -*- coding: utf-8 -*-

"""Explanations of the conversions performed between the confidence scales
implemented in :mod:`stix2.confidence.scales`.

The functions in :mod:`stix2.confidence.scales` collapse every qualitative
judgement onto a single STIX confidence integer (0-100). That single integer
hides the precision of the original judgement: converting a level from one
organisation's scale into another organisation's scale is therefore a
*lossy* mapping, not an invertible one.

This module does not perform any conversion itself and it does not change the
behaviour of the existing conversion functions. Every value, band and error
documented here is obtained by *calling* the functions in
:mod:`stix2.confidence.scales`, so the explanation always describes what the
library actually does.

Three scales are covered, as defined in STIX(TM) Version 2.1, Part 1: STIX
Core Concepts, Appendix B:

* ``"admiralty"`` - the NATO Admiralty credibility scale
  (:func:`~stix2.confidence.scales.admiralty_credibility_to_value` /
  :func:`~stix2.confidence.scales.value_to_admiralty_credibility`)
* ``"wep"`` - the Words of Estimative Probability scale
  (:func:`~stix2.confidence.scales.wep_to_value` /
  :func:`~stix2.confidence.scales.value_to_wep`)
* ``"dni"`` - the Director of National Intelligence scale
  (:func:`~stix2.confidence.scales.dni_to_value` /
  :func:`~stix2.confidence.scales.value_to_dni`)

For every conversion the explanation traces the full path
**source level -> STIX intermediate value -> target level**, states the range
of STIX values (and hence the range of source levels) the target level really
stands for, and flags the judgements that cannot be expressed numerically.

Deviations between the normative STIX 2.1 Appendix B tables and this
implementation are reported separately through :func:`scale_deviations` and
are never silently "fixed".
"""

from dataclasses import dataclass, field

from . import scales

#: The scales supported by this module, keyed by the identifier accepted by
#: every public function below.
ADMIRALTY = "admiralty"
WEP = "wep"
DNI = "dni"

SCALES = (ADMIRALTY, WEP, DNI)


@dataclass(frozen=True)
class ScaleLevel:
    """One qualitative level of a confidence scale.

    Attributes:
        label: The exact (case sensitive) string accepted by the corresponding
            ``*_to_value`` function and returned by the corresponding
            ``value_to_*`` function.
        stix_value: The single STIX confidence integer the level is collapsed
            to when converting *from* the scale. This is the value the
            implementation actually returns, including any documented
            deviation (see :func:`scale_deviations`).
        value_range: The inclusive ``(low, high)`` STIX confidence band that
            maps *back onto* this level when converting *to* the scale.
        numeric: ``False`` for judgements the scale deliberately refuses to
            quantify. Such levels have no ``stix_value`` / ``value_range``.
    """

    label: str
    stix_value: int = None
    value_range: tuple = None
    numeric: bool = True


@dataclass(frozen=True)
class ScaleDescription:
    """Static description of one confidence scale and of its levels.

    Attributes:
        name: The scale identifier (one of :data:`SCALES`).
        title: Human readable name of the scale.
        levels: Numerically representable levels, in scale order.
        non_numeric_levels: Levels that cannot be expressed as a STIX
            confidence value, together with the reason why.
    """

    name: str
    title: str
    levels: tuple
    non_numeric_levels: tuple = field(default_factory=tuple)


@dataclass(frozen=True)
class NonNumericLevel:
    """A scale judgement that deliberately has no numerical representation.

    Attributes:
        label: The exact level string.
        reason: Why no STIX confidence value exists for it and what the
            implementation does when it is handed to a conversion function.
    """

    label: str
    reason: str


@dataclass(frozen=True)
class ScaleDeviation:
    """A documented difference between the normative scale and the code.

    Attributes:
        scale: The scale the deviation belongs to.
        location: Where the deviation is observable (function or table name).
        normative: What STIX 2.1 Appendix B prescribes.
        implemented: What this implementation actually does.
        impact: The practical consequence for conversions.
        kind: ``"implementation"`` when the code diverges from the
            specification, ``"documentation"`` when only a docstring/table is
            wrong and the runtime behaviour matches the specification.
    """

    scale: str
    location: str
    normative: str
    implemented: str
    impact: str
    kind: str


@dataclass(frozen=True)
class ConversionStep:
    """One row of a conversion explanation.

    Attributes:
        source_label: The qualitative level on the source scale.
        stix_value: The STIX confidence integer the source level is collapsed
            to (the intermediate value).
        target_label: The qualitative level that integer is then mapped to.
        target_value_range: Inclusive ``(low, high)`` band of STIX values that
            map to ``target_label``.
        source_levels_covered: Source-scale labels whose own STIX values fall
            inside ``target_value_range``. When more than one label is covered,
            the target level cannot distinguish those source judgements.
        lossy: Always ``True`` for the cross-scale conversions described here:
            a band of values is represented by a single label, so the mapping
            is not invertible.
        round_trip_stable: ``True`` when feeding ``stix_value`` through the
            target-to-value function and back again still yields
            ``source_label`` for this anchor. This is a property of the single
            anchor point only; it does **not** make the mapping reversible in
            general.
    """

    source_label: str
    stix_value: int
    target_label: str
    target_value_range: tuple
    source_levels_covered: tuple
    lossy: bool
    round_trip_stable: bool


@dataclass(frozen=True)
class ConversionExplanation:
    """Full explanation of a conversion between two scales.

    Attributes:
        source_scale: Identifier of the source scale.
        target_scale: Identifier of the target scale.
        steps: One :class:`ConversionStep` per numerically representable
            source level, tracing source level -> STIX value -> target level.
        non_numeric: Source-scale judgements that cannot participate in the
            conversion because they have no numerical representation.
        note: Plain language summary of why the conversion is lossy.
    """

    source_scale: str
    target_scale: str
    steps: tuple
    non_numeric: tuple
    note: str


# The function pairs actually used by the library. The explanation layer only
# ever reaches the scale values through these callables, which is what keeps
# the explanation consistent with the live behaviour.
_TO_VALUE = {
    ADMIRALTY: scales.admiralty_credibility_to_value,
    WEP: scales.wep_to_value,
    DNI: scales.dni_to_value,
}

_FROM_VALUE = {
    ADMIRALTY: scales.value_to_admiralty_credibility,
    WEP: scales.value_to_wep,
    DNI: scales.value_to_dni,
}

_TITLES = {
    ADMIRALTY: "Admiralty Credibility scale",
    WEP: "Words of Estimative Probability (WEP) scale",
    DNI: "Director of National Intelligence (DNI) scale",
}

# Qualitative levels, in scale order. The values are intentionally not
# hard-coded: they are resolved from the conversion functions at build time.
_LEVEL_LABELS = {
    ADMIRALTY: [
        "1 - Confirmed by other sources",
        "2 - Probably True",
        "3 - Possibly True",
        "4 - Doubtful",
        "5 - Improbable",
    ],
    WEP: [
        "Certain",
        "Highly likely/Almost Certain",
        "Likely/Probable",
        "Even Chance",
        "Unlikely/Probably Not",
        "Highly Unlikely/Almost Certainly Not",
        "Impossible",
    ],
    DNI: [
        "Almost Certain / Nearly Certain",
        "Very Likely / Highly Probable",
        "Likely / Probable",
        "Roughly Even Chance / Roughly Even Odds",
        "Unlikely / Improbable",
        "Very Unlikely / Highly Improbable",
        "Almost No Chance / Remote",
    ],
}

_NON_NUMERIC = {
    ADMIRALTY: [
        NonNumericLevel(
            label="6 - Truth cannot be judged",
            reason=(
                "The Admiralty scale reserves level 6 for information whose "
                "truth cannot be judged. STIX 2.1 Appendix B assigns it no "
                "STIX confidence value ('Not present'), and "
                "admiralty_credibility_to_value() raises a ValueError for it. "
                "It cannot be converted to the WEP or DNI scale: no numerical "
                "intermediate exists, so there is nothing to map."
            ),
        ),
    ],
}

_DEVIATIONS = [
    ScaleDeviation(
        scale=WEP,
        location="wep_to_value('Unlikely/Probably Not')",
        normative=(
            "STIX 2.1 Appendix B maps the WEP level "
            "'Unlikely/Probably Not' to the STIX confidence value 20."
        ),
        implemented=(
            "wep_to_value() returns 30. The docstring table of the same "
            "function still documents the normative value 20, so the code "
            "contradicts both the specification and its own documentation."
        ),
        impact=(
            "Any conversion starting from this WEP level uses 30 instead of "
            "20 as the intermediate STIX value. 30 still falls inside the "
            "20-39 'Unlikely/Probably Not' reverse band, so value_to_wep() "
            "round-trips to the same label, but the value fed into the "
            "Admiralty and DNI scales is shifted relative to the normative "
            "mapping. The behaviour is reported here, not changed."
        ),
        kind="implementation",
    ),
    ScaleDeviation(
        scale=WEP,
        location="value_to_zero_ten() docstring (0-10 scale)",
        normative=(
            "The STIX 2.1 Appendix B reverse table for the 0-10 scale maps "
            "the 85-94 band to the level '9'."
        ),
        implemented=(
            "The docstring table prints '95-94 -> 9', an impossible, "
            "inverted range and a typo. The code itself correctly returns "
            "'9' for 85-94 and '10' for 95-100, so only the documentation is "
            "wrong; runtime behaviour matches the specification."
        ),
        impact=(
            "No functional impact on the Admiralty/WEP/DNI conversions; "
            "recorded so the documentation defect is not mistaken for a "
            "change in behaviour."
        ),
        kind="documentation",
    ),
]


def _check_scale(scale):
    if scale not in SCALES:
        raise ValueError(
            "Unknown confidence scale %r. Supported scales: %s"
            % (scale, ", ".join(SCALES)),
        )


def _build_levels(scale):
    """Resolve the levels of `scale` by calling the conversion functions."""
    to_value = _TO_VALUE[scale]
    from_value = _FROM_VALUE[scale]
    levels = []
    for label in _LEVEL_LABELS[scale]:
        stix_value = to_value(label)
        target_label = from_value(stix_value)
        # Sanity check: the anchor must round-trip to its own label.
        assert target_label == label, (
            "anchor %r of scale %r round-trips to %r"
            % (label, scale, target_label)
        )
        # Derive the reverse band by probing every legal STIX value, again
        # through the public function rather than from a hard-coded table.
        low = high = stix_value
        while low - 1 >= 0 and from_value(low - 1) == label:
            low -= 1
        while high + 1 <= 100 and from_value(high + 1) == label:
            high += 1
        levels.append(
            ScaleLevel(
                label=label,
                stix_value=stix_value,
                value_range=(low, high),
            ),
        )
    return tuple(levels)


_SCALE_CACHE = {}


def describe_scale(scale):
    """Describe a single confidence scale and all of its levels.

    The STIX value and reverse band of every level are obtained by invoking the
    functions in :mod:`stix2.confidence.scales`, so the returned description
    reflects the implementation (including the deviations listed by
    :func:`scale_deviations`) rather than a separate, possibly stale, table.

    Args:
        scale (str): One of ``"admiralty"``, ``"wep"`` or ``"dni"``.

    Returns:
        ScaleDescription: The levels of the scale, each with its STIX anchor
        value and reverse value band, plus any non-numeric judgements.

    Raises:
        ValueError: If `scale` is not one of the supported scales.
    """
    _check_scale(scale)
    if scale not in _SCALE_CACHE:
        _SCALE_CACHE[scale] = ScaleDescription(
            name=scale,
            title=_TITLES[scale],
            levels=_build_levels(scale),
            non_numeric_levels=tuple(_NON_NUMERIC.get(scale, [])),
        )
    return _SCALE_CACHE[scale]


def explain_conversion(source_scale, target_scale):
    """Explain a conversion from one confidence scale to another.

    For every numerically representable source level the explanation follows
    the exact two hops the library performs::

        source level --(*_to_value)--> STIX value --(value_to_*)--> target level

    and reports the band of STIX values the target level actually represents.
    When several source levels fall inside that band, the corresponding
    :class:`ConversionStep` lists them in ``source_levels_covered``: those
    distinct judgements become indistinguishable after conversion, which is
    precisely the precision loss a single converted level hides.

    Judgements without a numerical representation (currently Admiralty level
    ``6 - Truth cannot be judged``) are returned in ``non_numeric`` and are
    never assigned a value.

    Args:
        source_scale (str): ``"admiralty"``, ``"wep"`` or ``"dni"``.
        target_scale (str): ``"admiralty"``, ``"wep"`` or ``"dni"``. It may
            equal `source_scale`, in which case the explanation documents the
            scale's own anchor-value/band relationship.

    Returns:
        ConversionExplanation: The traced, lossy, conversion.

    Raises:
        ValueError: If either scale identifier is unknown.
    """
    _check_scale(source_scale)
    _check_scale(target_scale)

    source = describe_scale(source_scale)
    target = describe_scale(target_scale)
    target_from_value = _FROM_VALUE[target_scale]

    # Map every reverse band of the target scale back to the source labels it
    # absorbs, using the source anchors as the reference points.
    target_band_coverage = {}
    for target_level in target.levels:
        low, high = target_level.value_range
        covered = tuple(
            source_level.label
            for source_level in source.levels
            if low <= source_level.stix_value <= high
        )
        target_band_coverage[target_level.label] = covered

    steps = []
    for source_level in source.levels:
        stix_value = source_level.stix_value
        target_label = target_from_value(stix_value)
        target_level = next(
            level for level in target.levels if level.label == target_label
        )
        # Round-trip stability of this single anchor: take the STIX anchor of
        # the target label and check the source scale maps it back to the same
        # source label.
        target_anchor = target_level.stix_value
        round_trip_stable = (
            _FROM_VALUE[source_scale](target_anchor) == source_level.label
        )
        steps.append(
            ConversionStep(
                source_label=source_level.label,
                stix_value=stix_value,
                target_label=target_label,
                target_value_range=target_level.value_range,
                source_levels_covered=target_band_coverage[target_label],
                lossy=True,
                round_trip_stable=round_trip_stable,
            ),
        )

    note = (
        "Each source level is first collapsed onto a single STIX confidence "
        "integer and that integer is then mapped onto the target band "
        "containing it. A target level stands for a whole band of STIX values, "
        "so several source levels can map to the same target level and the "
        "original qualitative judgement cannot be reconstructed from the "
        "result. This is a one-way, lossy mapping: it must not be described "
        "as reversible, even where an individual anchor round-trips to the "
        "same label."
    )

    return ConversionExplanation(
        source_scale=source_scale,
        target_scale=target_scale,
        steps=tuple(steps),
        non_numeric=source.non_numeric_levels,
        note=note,
    )


def scale_deviations(scale=None):
    """Return the documented deviations from STIX 2.1 Appendix B.

    The deviations are presented separately from the conversion explanation
    on purpose: the explanation describes what the code does, while this
    function states where the code (or its docstrings) disagrees with the
    normative tables. Existing conversion results are not modified.

    Args:
        scale (str): Optional scale identifier. When given, only deviations
            for that scale are returned.

    Returns:
        tuple[ScaleDeviation]: The matching deviations, possibly empty.

    Raises:
        ValueError: If `scale` is given but is not a supported scale.
    """
    if scale is None:
        return tuple(_DEVIATIONS)
    _check_scale(scale)
    return tuple(d for d in _DEVIATIONS if d.scale == scale)


def _format_range(value_range):
    low, high = value_range
    return str(low) if low == high else "%d-%d" % (low, high)


def render_explanation(explanation):
    """Render a :class:`ConversionExplanation` as plain readable text.

    The rendering contains, in order:

    * the source level -> STIX intermediate value -> target level trace,
    * the STIX value band each target level represents and the source levels
      absorbed by that band,
    * the judgements that cannot be numericised,
    * a reminder that the mapping is lossy and not reversible.

    Args:
        explanation (ConversionExplanation): Output of
            :func:`explain_conversion`.

    Returns:
        str: A human readable, fixed-width, explanation.
    """
    source = describe_scale(explanation.source_scale)

    lines = []
    lines.append(
        "Conversion: %s -> %s"
        % (source.title, _TITLES[explanation.target_scale]),
    )
    lines.append(
        "Path of every conversion: source level -> STIX confidence "
        "(0-100) -> target level",
    )
    lines.append("")
    header = (
        "Source level",
        "STIX",
        "Target level",
        "Target STIX band",
        "Source levels covered by that band",
    )
    rows = [header]
    for step in explanation.steps:
        covered = ", ".join(step.source_levels_covered)
        rows.append(
            (
                step.source_label,
                str(step.stix_value),
                step.target_label,
                _format_range(step.target_value_range),
                covered,
            ),
        )
    widths = [
        max(len(row[col]) for row in rows) for col in range(len(header))
    ]
    for row_index, row in enumerate(rows):
        lines.append(
            "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)),
        )
        if row_index == 0:
            lines.append("  ".join("-" * width for width in widths))

    lines.append("")
    for step in explanation.steps:
        if len(step.source_levels_covered) > 1:
            lines.append(
                "Precision loss: target level '%s' covers STIX %s, which "
                "absorbs %d distinct source levels (%s). Those judgements "
                "cannot be told apart after conversion."
                % (
                    step.target_label,
                    _format_range(step.target_value_range),
                    len(step.source_levels_covered),
                    ", ".join(step.source_levels_covered),
                ),
            )
    if not any(len(step.source_levels_covered) > 1
               for step in explanation.steps):
        lines.append(
            "No two source labels collide on a target band here, but every "
            "target label still represents a band of values rather than the "
            "single source anchor, so numeric precision is lost.",
        )

    if explanation.non_numeric:
        lines.append("")
        lines.append("Judgements that cannot be numericised:")
        for item in explanation.non_numeric:
            lines.append("  - %s" % item.label)
            lines.append("      %s" % item.reason)

    lines.append("")
    lines.append(explanation.note)

    relevant = scale_deviations(explanation.source_scale) + scale_deviations(
        explanation.target_scale,
    )
    if relevant:
        lines.append("")
        lines.append(
            "Normative-vs-implementation deviations affecting this "
            "conversion (see scale_deviations(); conversion results are "
            "unchanged):",
        )
        seen = set()
        for deviation in relevant:
            if deviation.location in seen:
                continue
            seen.add(deviation.location)
            lines.append("  - [%s] %s" % (deviation.kind, deviation.location))
            lines.append("      normative:     %s" % deviation.normative)
            lines.append("      implemented:   %s" % deviation.implemented)

    return "\n".join(lines)


def render_deviations(scale=None):
    """Render the deviations returned by :func:`scale_deviations` as text.

    Args:
        scale (str): Optional scale identifier to restrict the output.

    Returns:
        str: A human readable listing of the normative/implementation
            differences.
    """
    deviations = scale_deviations(scale)
    if not deviations:
        return "No documented deviations for the requested scale(s)."
    lines = []
    for deviation in deviations:
        lines.append(
            "[%s] %s - %s"
            % (deviation.kind, deviation.scale, deviation.location),
        )
        lines.append("  normative:   %s" % deviation.normative)
        lines.append("  implemented: %s" % deviation.implemented)
        lines.append("  impact:      %s" % deviation.impact)
        lines.append("")
    return "\n".join(lines).rstrip()
