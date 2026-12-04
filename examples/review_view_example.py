"""Demonstrate the STIX opinion/note review aggregation view.

Builds a small review corpus with:

* an identity that authors the review evidence,
* a threat actor and an indicator shared by one report (the review material),
* an opinion whose author changes attitude across two preserved versions,
* a side note (never a vote) citing both intelligence objects,
* an opinion citing a reference that is absent from the corpus.

Run from the repository root::

    python examples/review_view_example.py

The script is read-only with respect to the STIX objects it builds.
"""

import datetime as dt
import os
import sys

import pytz

# Allow running directly from a checkout without installing stix2.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import stix2  # noqa: E402
from stix2 import build_review_view  # noqa: E402

UTC = pytz.utc
T0 = dt.datetime(2026, 1, 10, 9, 0, 0, tzinfo=UTC)
T1 = dt.datetime(2026, 1, 11, 9, 0, 0, tzinfo=UTC)
T2 = dt.datetime(2026, 1, 12, 9, 0, 0, tzinfo=UTC)

IDENTITY = "identity--a1b2c3d4-0000-4000-8000-000000000001"
THREAT_ACTOR = "threat-actor--a1b2c3d4-0000-4000-8000-000000000002"
INDICATOR = "indicator--a1b2c3d4-0000-4000-8000-000000000003"
REPORT = "report--a1b2c3d4-0000-4000-8000-000000000004"
OPINION = "opinion--a1b2c3d4-0000-4000-8000-000000000005"
NOTE = "note--a1b2c3d4-0000-4000-8000-000000000006"
GHOST_REF = "relationship--a1b2c3d4-0000-4000-8000-000000000007"


def build_corpus():
    identity = stix2.Identity(
        id=IDENTITY, name="CTI Review Desk", identity_class="organization",
        created=T0, modified=T0,
    )
    actor = stix2.ThreatActor(
        id=THREAT_ACTOR, name="Nordic Lynx", created=T0, modified=T0,
        created_by_ref=IDENTITY,
    )
    indicator = stix2.Indicator(
        id=INDICATOR, name="C2 domain",
        pattern="[domain-name:value = 'c2.example.invalid']",
        pattern_type="stix", created=T0, modified=T0,
        created_by_ref=IDENTITY,
    )
    report = stix2.Report(
        id=REPORT, name="Weekly review material", published=T0,
        created=T0, modified=T0, created_by_ref=IDENTITY,
        object_refs=[THREAT_ACTOR, INDICATOR],
    )

    opinion_v1 = stix2.Opinion(
        id=OPINION, created=T0, modified=T1, created_by_ref=IDENTITY,
        opinion="agree", explanation="The targeting claim matches prior reporting.",
        object_refs=[THREAT_ACTOR],
    )
    # The same author later revises their attitude; both versions survive.
    opinion_v2 = stix2.new_version(
        opinion_v1, opinion="disagree",
        explanation="New infrastructure data weakens the attribution.",
        modified=T2,
    )
    note = stix2.Note(
        id=NOTE, created=T1, modified=T1, created_by_ref=IDENTITY,
        content="Side note: check the certificate overlap before the meeting.",
        abstract="certificate overlap", authors=["Analyst Mei"],
        object_refs=[THREAT_ACTOR, INDICATOR],
    )
    ghost_opinion = stix2.Opinion(
        created=T1, modified=T1, created_by_ref=IDENTITY,
        opinion="neutral", explanation="References a relationship not in this pack.",
        object_refs=[GHOST_REF],
    )
    return [
        identity, actor, indicator, report,
        opinion_v1, opinion_v2, note, ghost_opinion,
    ]


def main():
    view = build_review_view(build_corpus())
    print(view.render_text())
    print("JSON summary keys:", sorted(view.to_dict().keys()))


if __name__ == "__main__":
    main()
