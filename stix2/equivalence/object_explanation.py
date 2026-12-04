"""STIX object similarity explanations.

This module is a convenience entry point for the explanation layer implemented
in :mod:`stix2.equivalence.object`. It re-exports the structured explanation
types and the main ``explain_object_similarity`` /
``explain_object_equivalence`` entry points, so analysts and integrations can
import the capability directly::

    from stix2.equivalence.object_explanation import explain_object_similarity

The explanation is produced by the same scoring loop as
:func:`stix2.equivalence.object.object_similarity` and therefore always
reproduces the existing score and threshold decision; it does not change the
score semantics of any old call.
"""

from .object import (
    PropertyContribution, ReferenceEvidence, ReferenceMatch,
    SimilarityExplanation, SkippedProperty, explain_entity_similarity,
    explain_object_equivalence, explain_object_similarity, explain_similarity,
    object_similarity_explanation, render_explanation,
    render_similarity_explanation,
)

__all__ = [
    "PropertyContribution",
    "ReferenceEvidence",
    "ReferenceMatch",
    "SimilarityExplanation",
    "SkippedProperty",
    "explain_entity_similarity",
    "explain_object_equivalence",
    "explain_object_similarity",
    "explain_similarity",
    "object_similarity_explanation",
    "render_explanation",
    "render_similarity_explanation",
]
