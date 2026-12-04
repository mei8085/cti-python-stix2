"""Evidence view entry point (alias module).

The Sighting offline evidence view is implemented in
:mod:`stix2.sighting_evidence`; this module provides the shorter
``stix2.evidence`` import path and the most common function/class names.
"""

from .sighting_evidence import (
    EVIDENCE_INSUFFICIENT, EVIDENCE_PARTIAL, EVIDENCE_SUFFICIENT, EvidenceNode,
    EvidenceReport, EvidenceView, ObjectResolver, SightingEvidence,
    SightingEvidenceReport, SightingEvidenceView, analyze_sighting_evidence,
    build_evidence_view, build_sighting_evidence_view, build_view,
    build_view_for_sighting_id, create_sighting_evidence_view,
    generate_sighting_evidence_view, get_sighting_evidence,
    get_sighting_evidence_view, sighting_evidence_view, view_sighting_evidence,
)

__all__ = [
    "SightingEvidenceView",
    "SightingEvidence",
    "EvidenceView",
    "SightingEvidenceReport",
    "EvidenceReport",
    "EvidenceNode",
    "ObjectResolver",
    "build_sighting_evidence_view",
    "build_view",
    "sighting_evidence_view",
    "get_sighting_evidence_view",
    "get_sighting_evidence",
    "view_sighting_evidence",
    "analyze_sighting_evidence",
    "create_sighting_evidence_view",
    "generate_sighting_evidence_view",
    "build_evidence_view",
    "build_view_for_sighting_id",
    "EVIDENCE_SUFFICIENT",
    "EVIDENCE_PARTIAL",
    "EVIDENCE_INSUFFICIENT",
]
