"""Python APIs for STIX 2 Object-based Semantic Equivalence and Similarity."""
import collections
from dataclasses import dataclass, field
import datetime
import itertools
import logging
import time
from typing import Any, Optional

from ...datastore import DataSource, DataStoreMixin, Filter
from ...utils import STIXdatetime, parse_into_datetime
from ..pattern import equivalent_patterns

logger = logging.getLogger(__name__)


def object_equivalence(
    obj1, obj2, prop_scores=None, threshold=70, ds1=None,
    ds2=None, ignore_spec_version=False,
    versioning_checks=False, max_depth=1, **weight_dict
):
    """This method returns a true/false value if two objects are semantically equivalent.
    Internally, it calls the object_similarity function and compares it against the given
    threshold value.

    Args:
        obj1: A stix2 object instance
        obj2: A stix2 object instance
        prop_scores: A dictionary that can hold individual property scores,
            weights, contributing score, matching score and sum of weights.
            When omitted a fresh dictionary is created for every call, so
            consecutive comparisons never share state.
        threshold: A numerical value between 0 and 100 to determine the minimum
            score to result in successfully calling both objects equivalent. This
            value can be tuned.
        ds1 (optional): A DataStore object instance from which to pull related objects
        ds2 (optional): A DataStore object instance from which to pull related objects
        ignore_spec_version: A boolean indicating whether to test object types
            that belong to different spec versions (STIX 2.0 and STIX 2.1 for example).
            If set to True this check will be skipped.
        versioning_checks: A boolean indicating whether to test multiple revisions
            of the same object (when present) to maximize similarity against a
            particular version. If set to True the algorithm will perform this step.
        max_depth: A positive integer indicating the maximum recursion depth the
            algorithm can reach when de-referencing objects and performing the
            object_similarity algorithm.
        weight_dict: A dictionary that can be used to override what checks are done
            to objects in the similarity process.

    Returns:
        bool: True if the result of the object similarity is greater than or equal to
            the threshold value. False otherwise.

    Warning:
        Object types need to have property weights defined for the similarity process.
        Otherwise, those objects will not influence the final score. The WEIGHTS
        dictionary under `stix2.equivalence.object` can give you an idea on how to add
        new entries and pass them via the `weight_dict` argument. Similarly, the values
        or methods can be fine tuned for a particular use case.

    Note:
        Default weight_dict:

        .. include:: ../../similarity_weights.rst

    Note:
        This implementation follows the Semantic Equivalence Committee Note.
        see `the Committee Note <link here>`__.

    """
    if prop_scores is None:
        prop_scores = {}
    similarity_result = object_similarity(
        obj1, obj2, prop_scores, ds1, ds2, ignore_spec_version,
        versioning_checks, max_depth, **weight_dict
    )
    if similarity_result >= threshold:
        return True
    return False


class _FrameTrace:
    """Recording of a single ``object_similarity`` invocation (one comparison
    level, including every recursively de-referenced object).

    Instances are owned by a :class:`_Trace` and never stored on module-level
    state, so each comparison gets a completely independent recording.
    """

    __slots__ = (
        "type_name", "lhs_id", "rhs_id", "depth", "rows", "skipped",
        "method", "method_detailed", "totals",
    )

    def __init__(self, type_name, lhs_id, rhs_id, depth):
        self.type_name = type_name
        self.lhs_id = lhs_id
        self.rhs_id = rhs_id
        self.depth = depth
        #: One plain dict per property that actually accumulated a score.
        self.rows = []
        #: One plain dict per configured candidate that did not accumulate.
        self.skipped = []
        #: Name of the custom ``method`` used for this type, if any.
        self.method = None
        #: Whether that method populated the legacy ``prop_scores`` mapping.
        self.method_detailed = False
        self.totals = None


class _Trace:
    """A per-comparison recording tree threaded through the scoring loop.

    A new instance is created for every top-level explanation (and may be
    supplied by instrumented callers). Recursive reference comparisons push
    child :class:`_FrameTrace` frames; reference comparators attach their
    provenance evidence through the single pending-evidence slot, which the
    owning property row consumes immediately after the comparator returns.
    """

    def __init__(self):
        self.frames = []
        self._stack = []
        self._pending_evidence = None

    def push_frame(self, type_name, lhs_id, rhs_id, depth):
        frame = _FrameTrace(type_name, lhs_id, rhs_id, depth)
        self.frames.append(frame)
        self._stack.append(frame)
        return frame

    def pop_frame(self):
        return self._stack.pop()

    @property
    def current(self):
        return self._stack[-1] if self._stack else None

    def set_pending_evidence(self, evidence):
        self._pending_evidence = evidence

    def take_pending_evidence(self):
        evidence = self._pending_evidence
        self._pending_evidence = None
        return evidence


def object_similarity(
    obj1, obj2, prop_scores=None, ds1=None, ds2=None,
    ignore_spec_version=False, versioning_checks=False,
    max_depth=1, **weight_dict
):
    """This method returns a measure of similarity depending on how
    similar the two objects are.

    Args:
        obj1: A stix2 object instance
        obj2: A stix2 object instance
        prop_scores: A dictionary that can hold individual property scores,
            weights, contributing score, matching score and sum of weights.
            When omitted a fresh dictionary is created per call.
        ds1 (optional): A DataStore object instance from which to pull related objects
        ds2 (optional): A DataStore object instance from which to pull related objects
        ignore_spec_version: A boolean indicating whether to test object types
            that belong to different spec versions (STIX 2.0 and STIX 2.1 for example).
            If set to True this check will be skipped.
        versioning_checks: A boolean indicating whether to test multiple revisions
            of the same object (when present) to maximize similarity against a
            particular version. If set to True the algorithm will perform this step.
        max_depth: A positive integer indicating the maximum recursion depth the
            algorithm can reach when de-referencing objects and performing the
            object_similarity algorithm.
        weight_dict: A dictionary that can be used to override what checks are done
            to objects in the similarity process. A private ``_trace`` key may be
            supplied by the explanation layer to record the comparison without
            affecting the score.

    Returns:
        float: A number between 0.0 and 100.0 as a measurement of similarity.

    Warning:
        Object types need to have property weights defined for the similarity process.
        Otherwise, those objects will not influence the final score. The WEIGHTS
        dictionary under `stix2.equivalence.object` can give you an idea on how to add
        new entries and pass them via the `weight_dict` argument. Similarly, the values
        or methods can be fine tuned for a particular use case.

    Note:
        Default weight_dict:

        .. include:: ../../similarity_weights.rst

    Note:
        This implementation follows the Semantic Equivalence Committee Note.
        see `the Committee Note <link here>`__.

    """
    # Private instrumentation carrier used by explain_object_similarity().
    # It is never part of the public weight configuration.
    trace = weight_dict.pop("_trace", None)

    if prop_scores is None:
        prop_scores = {}

    weights = WEIGHTS.copy()

    if weight_dict:
        weights.update(weight_dict)

    weights["_internal"] = {
        "ignore_spec_version": ignore_spec_version,
        "versioning_checks": versioning_checks,
        "ds1": ds1,
        "ds2": ds2,
        "max_depth": max_depth,
    }

    type1, type2 = obj1["type"], obj2["type"]

    if type1 != type2:
        raise ValueError('The objects to compare must be of the same type!')

    if ignore_spec_version is False and obj1.get("spec_version", "2.0") != obj2.get("spec_version", "2.0"):
        raise ValueError('The objects to compare must be of the same spec version!')

    frame = None
    if trace is not None:
        frame = trace.push_frame(type1, obj1.get("id"), obj2.get("id"), max_depth)
        # Carried inside the resolved weights so reference comparators and
        # recursive calls can report provenance to the same per-call trace.
        weights["_trace"] = trace

    try:
        try:
            weights[type1]
        except KeyError:
            logger.warning("'%s' type has no 'weights' dict specified & thus no object similarity method to call!", type1)
            sum_weights = matching_score = 0
            if frame is not None:
                frame.skipped.append({
                    "property": None,
                    "reason": "type_not_configured",
                    "detail": (
                        "No weight configuration exists for type '%s', so no "
                        "property check ran and no attribute contributed." % type1
                    ),
                    "configured_weight": None,
                    "configured_comparator": None,
                    "kind": "type",
                })
        else:
            try:
                method = weights[type1]["method"]
            except KeyError:
                logger.debug("Starting object similarity process between: '%s' and '%s'", obj1["id"], obj2["id"])
                matching_score = 0.0
                sum_weights = 0.0

                for prop in weights[type1]:
                    configured_entry = weights[type1][prop]
                    is_weighted_check = (
                        isinstance(configured_entry, tuple)
                        and len(configured_entry) == 2
                        and isinstance(configured_entry[0], (int, float))
                        and callable(configured_entry[1])
                    )

                    if check_property_present(prop, obj1, obj2):
                        w = weights[type1][prop][0]
                        comp_funct = weights[type1][prop][1]
                        prop_scores[prop] = {}
                        row_evidence = None
                        used_comparator_name = comp_funct.__name__

                        if comp_funct == partial_timestamp_based:
                            component_score = comp_funct(obj1[prop], obj2[prop], weights[type1]["tdelta"])
                            contributing_score = w * component_score
                        elif comp_funct == partial_location_distance:
                            threshold = weights[type1]["threshold"]
                            component_score = comp_funct(obj1["latitude"], obj1["longitude"], obj2["latitude"], obj2["longitude"], threshold)
                            contributing_score = w * component_score
                        elif comp_funct == reference_check or comp_funct == list_reference_check:
                            if max_depth > 0:
                                weights["_internal"]["max_depth"] = max_depth - 1
                                ds1, ds2 = weights["_internal"]["ds1"], weights["_internal"]["ds2"]
                                if _datastore_check(ds1, ds2):
                                    component_score = comp_funct(obj1[prop], obj2[prop], ds1, ds2, **weights)
                                    contributing_score = w * component_score
                                    if trace is not None:
                                        row_evidence = trace.take_pending_evidence()
                                    used_comparator_name = comp_funct.__name__
                                elif comp_funct == reference_check:
                                    comp_funct = exact_match
                                    component_score = comp_funct(obj1[prop], obj2[prop])
                                    contributing_score = w * component_score
                                    used_comparator_name = comp_funct.__name__
                                    if trace is not None:
                                        row_evidence = _build_fallback_reference_evidence(
                                            prop, "single_ref", "id_exact_fallback",
                                            obj1[prop], obj2[prop], component_score,
                                            datastore_available=False,
                                        )
                                elif comp_funct == list_reference_check:
                                    comp_funct = partial_list_based
                                    component_score = comp_funct(obj1[prop], obj2[prop])
                                    contributing_score = w * component_score
                                    used_comparator_name = comp_funct.__name__
                                    if trace is not None:
                                        row_evidence = _build_fallback_reference_evidence(
                                            prop, "list_refs", "id_list_fallback",
                                            obj1[prop], obj2[prop], component_score,
                                            datastore_available=False,
                                        )
                                prop_scores[prop]["check_type"] = used_comparator_name
                            else:
                                # prevent excessive recursion: this property and
                                # its weight are deliberately not accumulated.
                                if frame is not None:
                                    frame.skipped.append({
                                        "property": prop,
                                        "reason": "max_depth_exhausted",
                                        "detail": (
                                            "Recursion depth reached its limit "
                                            "(max_depth=%s); the '%s' reference "
                                            "check was skipped and its weight (%s) "
                                            "was not added to the denominator."
                                            % (max_depth, prop, weights[type1][prop][0])
                                        ),
                                        "configured_weight": weights[type1][prop][0],
                                        "configured_comparator": weights[type1][prop][1].__name__,
                                        "kind": "depth",
                                    })
                                continue
                            weights["_internal"]["max_depth"] = max_depth
                        else:
                            component_score = comp_funct(obj1[prop], obj2[prop])
                            contributing_score = w * component_score

                        sum_weights += w
                        matching_score += contributing_score

                        prop_scores[prop]["weight"] = w
                        prop_scores[prop]["contributing_score"] = contributing_score
                        logger.debug("'%s' check -- weight: %s, contributing score: %s", prop, w, contributing_score)

                        if frame is not None:
                            frame.rows.append({
                                "property": prop,
                                "weight": w,
                                "component_score": component_score,
                                "contributing_score": contributing_score,
                                "comparator": used_comparator_name,
                                "configured_comparator": (
                                    weights[type1][prop][1].__name__
                                    if is_weighted_check else used_comparator_name
                                ),
                                "check_type": prop_scores[prop].get("check_type"),
                                "lhs_value": _safe_explanation_value(obj1.get(prop)),
                                "rhs_value": _safe_explanation_value(obj2.get(prop)),
                                "evidence": row_evidence,
                            })
                    else:
                        # The property is not present on both objects. Under the
                        # scoring contract such attributes are absent evidence:
                        # they are excluded from BOTH numerator and denominator
                        # and must never be recorded as a zero match.
                        if frame is not None:
                            frame.skipped.append(_missing_property_record(prop, obj1, obj2, weights[type1]))

                prop_scores["matching_score"] = matching_score
                prop_scores["sum_weights"] = sum_weights
                logger.debug("Matching Score: %s, Sum of Weights: %s", matching_score, sum_weights)
            else:
                logger.debug("Starting object similarity process between: '%s' and '%s'", obj1["id"], obj2["id"])
                if frame is not None:
                    frame.method = getattr(method, "__name__", repr(method))
                try:
                    matching_score, sum_weights = method(obj1, obj2, prop_scores, **weights[type1])
                    if frame is not None:
                        frame.method_detailed = bool(
                            prop_scores.get("matching_score") is not None
                            and prop_scores.get("sum_weights") is not None
                        )
                except TypeError:
                    # method doesn't support detailed output with prop_scores
                    matching_score, sum_weights = method(obj1, obj2, **weights[type1])
                logger.debug("Matching Score: %s, Sum of Weights: %s", matching_score, sum_weights)
                if frame is not None:
                    # A custom method collapses the property-level detail into
                    # its own (matching_score, sum_weights) contract. Record one
                    # reconstructing row for that method-level result and keep
                    # any detailed entries the method wrote.
                    method_ratio = (
                        matching_score / sum_weights if sum_weights > 0 else 0.0
                    )
                    frame.rows.append({
                        "property": "<method:%s>" % frame.method,
                        "weight": sum_weights,
                        "component_score": method_ratio,
                        "contributing_score": matching_score,
                        "comparator": frame.method,
                        "configured_comparator": frame.method,
                        "check_type": None,
                        "lhs_value": None,
                        "rhs_value": None,
                        "evidence": None,
                        "custom_method": True,
                    })

        if sum_weights <= 0:
            equivalence_score = 0
        else:
            equivalence_score = (matching_score / sum_weights) * 100.0

        if frame is not None:
            frame.totals = {
                "matching_score": matching_score,
                "sum_weights": sum_weights,
                "score": equivalence_score,
            }
        return equivalence_score
    finally:
        if trace is not None:
            trace.pop_frame()


def check_property_present(prop, obj1, obj2):
    """Helper method checks if a property is present on both objects."""
    if prop == "longitude_latitude":
        if all(x in obj1 and x in obj2 for x in ('latitude', 'longitude')):
            return True
    elif prop in obj1 and prop in obj2:
        return True
    return False


def partial_timestamp_based(t1, t2, tdelta):
    """Performs a timestamp-based matching via checking how close one timestamp is to another.

    Args:
        t1: A datetime string or STIXdatetime object.
        t2: A datetime string or STIXdatetime object.
        tdelta (float): A given time delta. This number is multiplied by 86400 (1 day) to
            extend or shrink your time change tolerance.

    Returns:
        float: Number between 0.0 and 1.0 depending on match criteria.

    """
    if not isinstance(t1, STIXdatetime):
        t1 = parse_into_datetime(t1)
    if not isinstance(t2, STIXdatetime):
        t2 = parse_into_datetime(t2)
    t1, t2 = time.mktime(t1.timetuple()), time.mktime(t2.timetuple())
    result = 1 - min(abs(t1 - t2) / (86400 * tdelta), 1)
    logger.debug("--\t\tpartial_timestamp_based '%s' '%s' tdelta: '%s'\tresult: '%s'", t1, t2, tdelta, result)
    return result


def partial_list_based(l1, l2):
    """Performs a partial list matching via finding the intersection between
    common values. Repeated values are counted only once. This method can be
    used for _refs equality checks when de-reference is not possible.

    Args:
        l1: A list of values.
        l2: A list of values.

    Returns:
        float: 1.0 if the value matches exactly, 0.0 otherwise.

    """
    l1_set, l2_set = set(l1), set(l2)
    result = len(l1_set.intersection(l2_set)) / max(len(l1_set), len(l2_set))
    logger.debug("--\t\tpartial_list_based '%s' '%s'\tresult: '%s'", l1, l2, result)
    return result


def exact_match(val1, val2):
    """Performs an exact value match based on two values. This method can be
    used for _ref equality check when de-reference is not possible.

    Args:
        val1: A value suitable for an equality test.
        val2: A value suitable for an equality test.

    Returns:
        float: 1.0 if the value matches exactly, 0.0 otherwise.

    """
    result = 0.0
    if val1 == val2:
        result = 1.0
    logger.debug("--\t\texact_match '%s' '%s'\tresult: '%s'", val1, val2, result)
    return result


def partial_string_based(str1, str2):
    """Performs a partial string match using the Jaro-Winkler distance algorithm.

    Args:
        str1: A string value to check.
        str2: A string value to check.

    Returns:
        float: Number between 0.0 and 1.0 depending on match criteria.

    """
    from rapidfuzz import fuzz
    result = fuzz.token_sort_ratio(str1, str2)
    logger.debug("--\t\tpartial_string_based '%s' '%s'\tresult: '%s'", str1, str2, result)
    return result / 100.0


def custom_pattern_based(pattern1, pattern2):
    """Performs a matching on Indicator Patterns.

    Args:
        pattern1: An Indicator pattern
        pattern2: An Indicator pattern

    Returns:
        float: Number between 0.0 and 1.0 depending on match criteria.

    """
    return equivalent_patterns(pattern1, pattern2)


def partial_external_reference_based(ext_refs1, ext_refs2):
    """Performs a matching on External References.

    Args:
        ext_refs1: A list of external references.
        ext_refs2: A list of external references.

    Returns:
        float: Number between 0.0 and 1.0 depending on matches.

    """
    allowed = {"veris", "cve", "capec", "mitre-attack"}
    matches = 0

    ref_pairs = itertools.chain(
        itertools.product(ext_refs1, ext_refs2),
    )

    for ext_ref1, ext_ref2 in ref_pairs:
        sn_match = False
        ei_match = False
        url_match = False
        source_name = None

        if check_property_present("source_name", ext_ref1, ext_ref2):
            if ext_ref1["source_name"] == ext_ref2["source_name"]:
                source_name = ext_ref1["source_name"]
                sn_match = True
        if check_property_present("external_id", ext_ref1, ext_ref2):
            if ext_ref1["external_id"] == ext_ref2["external_id"]:
                ei_match = True
        if check_property_present("url", ext_ref1, ext_ref2):
            if ext_ref1["url"] == ext_ref2["url"]:
                url_match = True

        # Special case: if source_name is a STIX defined name and either
        # external_id or url match then its a perfect match and other entries
        # can be ignored.
        if sn_match and (ei_match or url_match) and source_name in allowed:
            result = 1.0
            logger.debug(
                "--\t\tpartial_external_reference_based '%s' '%s'\tresult: '%s'",
                ext_refs1, ext_refs2, result,
            )
            return result

        # Regular check. If the source_name (not STIX-defined) or external_id or
        # url matches then we consider the entry a match.
        if (sn_match or ei_match or url_match) and source_name not in allowed:
            matches += 1

    result = matches / max(len(ext_refs1), len(ext_refs2))
    logger.debug(
        "--\t\tpartial_external_reference_based '%s' '%s'\tresult: '%s'",
        ext_refs1, ext_refs2, result,
    )
    return result


def partial_location_distance(lat1, long1, lat2, long2, threshold):
    """Given two coordinates perform a matching based on its distance using the Haversine Formula.

    Args:
        lat1: Latitude value for first coordinate point.
        lat2: Latitude value for second coordinate point.
        long1: Longitude value for first coordinate point.
        long2: Longitude value for second coordinate point.
        threshold (float): A kilometer measurement for the threshold distance between these two points.

    Returns:
        float: Number between 0.0 and 1.0 depending on match.

    """
    from haversine import Unit, haversine
    distance = haversine((lat1, long1), (lat2, long2), unit=Unit.KILOMETERS)
    result = 1 - (distance / threshold)
    logger.debug(
        "--\t\tpartial_location_distance '%s' '%s' threshold: '%s'\tresult: '%s'",
        (lat1, long1), (lat2, long2), threshold, result,
    )
    return result


def _versioned_checks(ref1, ref2, ds1, ds2, **weights):
    """Checks multiple object versions if present in graph.
    Maximizes for the similarity score of a particular version."""
    results = {}
    trace = weights.get("_trace")
    candidates = []

    pairs = _object_pairs(
        _bucket_per_type(ds1.query([Filter("id", "=", ref1)])),
        _bucket_per_type(ds2.query([Filter("id", "=", ref2)])),
        weights,
    )
    ignore_spec_version = weights["_internal"]["ignore_spec_version"]
    versioning_checks = weights["_internal"]["versioning_checks"]
    max_depth = weights["_internal"]["max_depth"]

    for object1, object2 in pairs:
        frame_count_before = len(trace.frames) if trace is not None else 0
        result = object_similarity(
            object1, object2, ds1=ds1, ds2=ds2,
            ignore_spec_version=ignore_spec_version,
            versioning_checks=versioning_checks,
            max_depth=max_depth, **weights,
        )
        child_frames = (
            trace.frames[frame_count_before:] if trace is not None else []
        )
        candidates.append({
            "lhs_id": object1["id"],
            "rhs_id": object2["id"],
            "value": result,
            "child_frames": child_frames,
        })
        if ref1 not in results:
            results[ref1] = {"matched": ref2, "value": result}
        elif result > results[ref1]["value"]:
            results[ref1] = {"matched": ref2, "value": result}

    result = results.get(ref1, {}).get("value", 0.0)
    if trace is not None:
        # Provenance for the explanation: every revision pair that was tried
        # and the best one selected by the maximization rule.
        trace.set_pending_evidence({
            "kind": "versioned",
            "lhs_ref": ref1,
            "rhs_ref": ref2,
            "resolution": "versioned_dereference",
            "candidates": candidates,
            "chosen": results.get(ref1),
            "aggregate": result / 100.0,
        })
    logger.debug(
        "--\t\t_versioned_checks '%s' '%s'\tresult: '%s'",
        ref1, ref2, result,
    )
    return result


def reference_check(ref1, ref2, ds1, ds2, **weights):
    """For two references, de-reference the object and perform object_similarity.
    The score influences the result of an edge check."""
    type1, type2 = ref1.split("--")[0], ref2.split("--")[0]
    result = 0.0
    trace = weights.get("_trace")
    evidence = None

    if type1 == type2 and type1 in weights:
        ignore_spec_version = weights["_internal"]["ignore_spec_version"]
        versioning_checks = weights["_internal"]["versioning_checks"]
        max_depth = weights["_internal"]["max_depth"]
        if versioning_checks:
            frame_count_before = len(trace.frames) if trace is not None else 0
            versioned_value = _versioned_checks(ref1, ref2, ds1, ds2, **weights)
            child_frames = (
                trace.frames[frame_count_before:] if trace is not None else []
            )
            version_evidence = (
                trace.take_pending_evidence() if trace is not None else None
            )
            result = versioned_value / 100.0
            if trace is not None:
                evidence = {
                    "kind": "single_ref",
                    "resolution": "versioned_dereference",
                    "lhs_ref": ref1,
                    "rhs_ref": ref2,
                    "lhs_found": True,
                    "rhs_found": True,
                    "score": result,
                    "version_evidence": version_evidence,
                    "child_frames": child_frames,
                }
        else:
            o1, o2 = ds1.get(ref1), ds2.get(ref2)
            if o1 and o2:
                frame_count_before = len(trace.frames) if trace is not None else 0
                nested_score = object_similarity(
                    o1, o2, ds1=ds1, ds2=ds2,
                    ignore_spec_version=ignore_spec_version,
                    versioning_checks=versioning_checks,
                    max_depth=max_depth, **weights,
                )
                child_frames = (
                    trace.frames[frame_count_before:] if trace is not None else []
                )
                result = nested_score / 100.0
                if trace is not None:
                    evidence = {
                        "kind": "single_ref",
                        "resolution": "datastore_dereference",
                        "lhs_ref": ref1,
                        "rhs_ref": ref2,
                        "lhs_found": True,
                        "rhs_found": True,
                        "lhs_object_id": o1.get("id") if hasattr(o1, "get") else ref1,
                        "rhs_object_id": o2.get("id") if hasattr(o2, "get") else ref2,
                        "score": result,
                        "child_frames": child_frames,
                    }
            elif trace is not None:
                # The stores were consulted but at least one referenced object
                # is not present. The scoring rule assigns this edge 0; the
                # explanation reports that as missing evidence rather than as
                # a contradicting attribute value.
                evidence = {
                    "kind": "single_ref",
                    "resolution": "unresolved_in_datastore",
                    "lhs_ref": ref1,
                    "rhs_ref": ref2,
                    "lhs_found": bool(o1),
                    "rhs_found": bool(o2),
                    "score": 0.0,
                    "child_frames": [],
                }
    elif trace is not None:
        evidence = {
            "kind": "single_ref",
            "resolution": (
                "type_mismatch" if type1 != type2 else "type_not_configured"
            ),
            "lhs_ref": ref1,
            "rhs_ref": ref2,
            "type1": type1,
            "type2": type2,
            "lhs_found": None,
            "rhs_found": None,
            "score": 0.0,
            "child_frames": [],
        }

    if trace is not None and evidence is not None:
        trace.set_pending_evidence(evidence)

    logger.debug(
        "--\t\treference_check '%s' '%s'\tresult: '%s'",
        ref1, ref2, result,
    )
    return result


def list_reference_check(refs1, refs2, ds1, ds2, **weights):
    """For objects that contain multiple references (i.e., object_refs) perform
    the same de-reference procedure and perform object_similarity.
    The score influences the objects containing these references. The result is
    weighted on the amount of unique objects that could 1) be de-referenced 2) """
    results = {}
    trace = weights.get("_trace")
    pair_records = []

    buckets1 = _bucket_per_type(refs1, "id-split")
    buckets2 = _bucket_per_type(refs2, "id-split")
    pairs = _object_pairs(buckets1, buckets2, weights)

    for ref1, ref2 in pairs:
        type1, type2 = ref1.split("--")[0], ref2.split("--")[0]
        if type1 == type2:
            score = reference_check(ref1, ref2, ds1, ds2, **weights)
            pair_evidence = (
                trace.take_pending_evidence() if trace is not None else None
            )
            if trace is not None:
                pair_records.append({
                    "lhs_ref": ref1,
                    "rhs_ref": ref2,
                    "score": score,
                    "evidence": pair_evidence,
                })

            if ref1 not in results:
                results[ref1] = {"matched": ref2, "value": score}
            elif score > results[ref1]["value"]:
                results[ref1] = {"matched": ref2, "value": score}

            if ref2 not in results:
                results[ref2] = {"matched": ref1, "value": score}
            elif score > results[ref2]["value"]:
                results[ref2] = {"matched": ref1, "value": score}

    result = 0.0
    total_sum = sum(x["value"] for x in results.values())
    max_score = len(results)

    if max_score > 0:
        result = total_sum / max_score

    if trace is not None:
        # Explain which reference ids never entered a comparable pair and why.
        excluded_refs = []
        common_types = set(buckets1.keys()).intersection(buckets2.keys())
        for side, buckets, other in (
            ("lhs", buckets1, buckets2),
            ("rhs", buckets2, buckets1),
        ):
            for ref_type, ref_ids in buckets.items():
                for ref_id in ref_ids:
                    if ref_type not in weights:
                        reason = "type_not_configured"
                        detail = (
                            "Reference '%s' has type '%s', which has no weight "
                            "configuration, so it was not compared."
                            % (ref_id, ref_type)
                        )
                    elif ref_type not in common_types:
                        reason = "no_counterpart_type"
                        detail = (
                            "Reference '%s' has type '%s'; the other object has "
                            "no '%s' reference to pair it with."
                            % (ref_id, ref_type, ref_type)
                        )
                    else:
                        continue
                    excluded_refs.append({
                        "side": side,
                        "ref": ref_id,
                        "type": ref_type,
                        "reason": reason,
                        "detail": detail,
                    })

        trace.set_pending_evidence({
            "kind": "list_refs",
            "resolution": "datastore_dereference" if _datastore_check(ds1, ds2) else "id_list_fallback",
            "refs1": list(refs1),
            "refs2": list(refs2),
            "pairs": pair_records,
            "best": {ref_id: dict(match) for ref_id, match in results.items()},
            "total_sum": total_sum,
            "denominator": max_score,
            "aggregate": result,
            "excluded_refs": excluded_refs,
        })

    logger.debug(
        "--\t\tlist_reference_check '%s' '%s'\ttotal_sum: '%s'\tmax_score: '%s'\tresult: '%s'",
        refs1, refs2, total_sum, max_score, result,
    )
    return result


def _datastore_check(ds1, ds2):
    if (
        issubclass(ds1.__class__, (DataStoreMixin, DataSource)) or
        issubclass(ds2.__class__, (DataStoreMixin, DataSource))
    ):
        return True
    return False


def _bucket_per_type(graph, mode="type"):
    """Given a list of objects or references, bucket them by type.
    Depending on the list type: extract from 'type' property or using
    the 'id'.
    """
    buckets = collections.defaultdict(list)
    if mode == "type":
        [buckets[obj["type"]].append(obj) for obj in graph]
    elif mode == "id-split":
        [buckets[obj.split("--")[0]].append(obj) for obj in graph]
    return buckets


def _object_pairs(graph1, graph2, weights):
    """Returns a generator with the product of the comparable
    objects for the graph similarity process. It determines
    objects in common between graphs and objects with weights.
    """
    types_in_common = set(graph1.keys()).intersection(graph2.keys())
    testable_types = types_in_common.intersection(weights.keys())

    return itertools.chain.from_iterable(
        itertools.product(graph1[stix_type], graph2[stix_type])
        for stix_type in testable_types
    )


# default weights used for the similarity process
WEIGHTS = {
    "attack-pattern": {
        "name": (30, partial_string_based),
        "external_references": (70, partial_external_reference_based),
    },
    "campaign": {
        "name": (60, partial_string_based),
        "aliases": (40, partial_list_based),
    },
    "course-of-action": {
        "name": (60, partial_string_based),
        "external_references": (40, partial_external_reference_based),
    },
    "grouping": {
        "name": (20, partial_string_based),
        "context": (20, partial_string_based),
        "object_refs": (60, list_reference_check),
    },
    "identity": {
        "name": (60, partial_string_based),
        "identity_class": (20, exact_match),
        "sectors": (20, partial_list_based),
    },
    "incident": {
        "name": (30, partial_string_based),
        "external_references": (70, partial_external_reference_based),
    },
    "indicator": {
        "indicator_types": (15, partial_list_based),
        "pattern": (80, custom_pattern_based),
        "valid_from": (5, partial_timestamp_based),
        "tdelta": 1,  # One day interval
    },
    "intrusion-set": {
        "name": (20, partial_string_based),
        "external_references": (60, partial_external_reference_based),
        "aliases": (20, partial_list_based),
    },
    "location": {
        "longitude_latitude": (34, partial_location_distance),
        "region": (33, exact_match),
        "country": (33, exact_match),
        "threshold": 1000.0,
    },
    "malware": {
        "malware_types": (20, partial_list_based),
        "name": (80, partial_string_based),
    },
    "marking-definition": {
        "name": (20, exact_match),
        "definition": (60, exact_match),
        "definition_type": (20, exact_match),
    },
    "relationship": {
        "relationship_type": (20, exact_match),
        "source_ref": (40, reference_check),
        "target_ref": (40, reference_check),
    },
    "report": {
        "name": (30, partial_string_based),
        "published": (10, partial_timestamp_based),
        "object_refs": (60, list_reference_check),
        "tdelta": 1,  # One day interval
    },
    "sighting": {
        "first_seen": (5, partial_timestamp_based),
        "last_seen": (5, partial_timestamp_based),
        "sighting_of_ref": (40, reference_check),
        "observed_data_refs": (20, list_reference_check),
        "where_sighted_refs": (20, list_reference_check),
        "summary": (10, exact_match),
    },
    "threat-actor": {
        "name": (60, partial_string_based),
        "threat_actor_types": (20, partial_list_based),
        "aliases": (20, partial_list_based),
    },
    "tool": {
        "tool_types": (20, partial_list_based),
        "name": (80, partial_string_based),
    },
    "vulnerability": {
        "name": (30, partial_string_based),
        "external_references": (70, partial_external_reference_based),
    },
}  # :autodoc-skip:


# ---------------------------------------------------------------------------
# Similarity explanation API
#
# The explanation layer is a *read-only view* of the trace recorded by the
# exact scoring loop above. It never recomputes a score on its own: every
# number in an explanation comes from the same accumulation that produces
# the value returned by object_similarity(), so the per-attribute rows can
# always reconstruct both the total score and the threshold verdict.
# ---------------------------------------------------------------------------


def _safe_explanation_value(value):
    """Convert a compared property value into a JSON-safe, readable form.

    STIX values (datetimes, nested objects/lists) are represented with plain
    Python/JSON types so an explanation can be serialised and inspected by
    analysts without holding live STIX objects.
    """
    if isinstance(value, (STIXdatetime, datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, collections.abc.Mapping):
        return {str(k): _safe_explanation_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_safe_explanation_value(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def _missing_property_record(prop, obj1, obj2, type_config):
    """Build the trace record for a configured candidate that is not present
    on both objects (and therefore does not participate in the score)."""
    entry = type_config.get(prop)
    configured_weight = None
    configured_comparator = None
    kind = "attribute"
    if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[0], (int, float)):
        configured_weight = entry[0]
        configured_comparator = getattr(entry[1], "__name__", repr(entry[1]))
    elif prop in ("tdelta", "threshold") or not isinstance(entry, tuple):
        # Scalar comparator parameters such as ``tdelta`` / ``threshold``
        # are configuration, not compared attributes.
        kind = "configuration"

    if prop == "longitude_latitude":
        missing = []
        for coordinate in ("latitude", "longitude"):
            if coordinate not in obj1:
                missing.append("%s on object 1" % coordinate)
            if coordinate not in obj2:
                missing.append("%s on object 2" % coordinate)
        reason = "missing_coordinates" if missing else "absent_on_both"
        detail = (
            "The geo-coordinate check needs latitude and longitude on both "
            "objects; missing: %s. This check was excluded from the weight "
            "denominator rather than scored as a mismatch."
            % (", ".join(missing) if missing else "both coordinate pairs")
        )
    elif prop in obj1 and prop in obj2:
        # check_property_present uses the same membership test; this branch is
        # only reached when the special longitude_latitude case failed.
        reason = "not_comparable"
        detail = "Property '%s' could not be compared and did not participate." % prop
    elif prop in obj1:
        reason = "missing_on_obj2"
        detail = (
            "Property '%s' is provided by the first organisation but absent "
            "from the second submission. It did not participate in the "
            "calculation and is not treated as evidence of disagreement." % prop
        )
    elif prop in obj2:
        reason = "missing_on_obj1"
        detail = (
            "Property '%s' is provided by the second organisation but absent "
            "from the first submission. It did not participate in the "
            "calculation and is not treated as evidence of disagreement." % prop
        )
    else:
        if kind == "configuration":
            reason = "configuration_parameter"
            detail = (
                "'%s' is a scalar parameter of the '%s' comparator (value %r), "
                "not an entity attribute; it configures the check rather than "
                "being compared itself." % (prop, configured_comparator or "comparator", entry)
            )
        else:
            reason = "absent_on_both"
            detail = (
                "Property '%s' is absent from both submissions. It did not "
                "participate in the calculation and carries no weight in the "
                "denominator." % prop
            )

    return {
        "property": prop,
        "reason": reason,
        "detail": detail,
        "configured_weight": configured_weight,
        "configured_comparator": configured_comparator,
        "kind": kind,
    }


def _fallback_match_evidence(lhs_ref, rhs_ref, score, resolution):
    return {
        "kind": "single_ref",
        "resolution": resolution,
        "lhs_ref": lhs_ref,
        "rhs_ref": rhs_ref,
        "lhs_found": None,
        "rhs_found": None,
        "score": score,
        "child_frames": [],
    }


def _build_fallback_reference_evidence(prop, kind, resolution, lhs, rhs, score,
                                       datastore_available):
    """Evidence recorded by the scoring loop when reference checks degrade to
    identifier-based comparison because no usable datastore was supplied."""
    evidence = {
        "kind": kind,
        "resolution": resolution,
        "property": prop,
        "datastore_available": datastore_available,
        "score": score,
        "child_frames": [],
    }

    if kind == "single_ref":
        evidence["pairs"] = [_fallback_match_evidence(lhs, rhs, score, resolution)]
        evidence["aggregation"] = (
            "No datastore was available; the reference identifiers were "
            "compared directly with exact equality (1.0 iff the ids are equal)."
        )
        return evidence

    # list_refs -> partial_list_based: |set(lhs) & set(rhs)| / max(|set(lhs)|, |set(rhs)|)
    lhs_ids = list(lhs or [])
    rhs_ids = list(rhs or [])
    lhs_set, rhs_set = set(lhs_ids), set(rhs_ids)
    common = sorted(lhs_set.intersection(rhs_set))
    pairs = []
    for ref in common:
        pairs.append({
            "lhs_ref": ref, "rhs_ref": ref, "score": 1.0,
            "evidence": _fallback_match_evidence(ref, ref, 1.0, "id_list_overlap"),
        })
    for ref in sorted(lhs_set.difference(rhs_set)):
        pairs.append({
            "lhs_ref": ref, "rhs_ref": None, "score": 0.0,
            "evidence": _fallback_match_evidence(ref, None, 0.0, "id_list_no_overlap"),
        })
    for ref in sorted(rhs_set.difference(lhs_set)):
        pairs.append({
            "lhs_ref": None, "rhs_ref": ref, "score": 0.0,
            "evidence": _fallback_match_evidence(None, ref, 0.0, "id_list_no_overlap"),
        })
    evidence["pairs"] = pairs
    evidence["overlap"] = {
        "intersection": common,
        "unique_lhs": sorted(lhs_set),
        "unique_rhs": sorted(rhs_set),
        "intersection_size": len(common),
        "denominator": max(len(lhs_set), len(rhs_set)),
    }
    evidence["aggregation"] = (
        "No datastore was available; reference identifiers were compared as "
        "sets: |intersection| / max(|unique refs on side 1|, |unique refs on "
        "side 2|) = %d / %d = %.4f. Unmatched identifiers stay in the "
        "denominator; no referenced object content was evaluated."
        % (len(common), max(len(lhs_set), len(rhs_set)), score)
    )
    return evidence


@dataclass(frozen=True)
class PropertyContribution:
    """One property that actually participated in a similarity comparison.

    The row is the exact weighted contribution accumulated by
    :func:`object_similarity`: ``contributing_score == weight * match_score``.
    Summing ``contributing_score`` over all rows yields ``matching_score`` and
    summing ``weight`` yields ``sum_weights``; together they reproduce the
    returned 0-100 score.
    """

    property: str
    weight: float
    match_score: float
    contributing_score: float
    comparator: str
    configured_comparator: Optional[str] = None
    check_type: Optional[str] = None
    lhs_value: Any = None
    rhs_value: Any = None
    weight_share: float = 0.0
    contribution_share: float = 0.0
    evidence: Optional["ReferenceEvidence"] = None
    custom_method: bool = False

    @property
    def name(self):
        """Alias for :attr:`property`."""
        return self.property

    @property
    def match_ratio(self):
        """The unweighted comparator result in ``[0.0, 1.0]``."""
        return self.match_score

    @property
    def contribution(self):
        """Alias for :attr:`contributing_score`."""
        return self.contributing_score

    def to_dict(self):
        return _dataclass_to_dict(self)

    def __getitem__(self, key):
        aliases = {
            "name": "property",
            "score": "match_score",
            "ratio": "match_score",
            "match": "match_score",
            "contribution": "contributing_score",
            "contributing": "contributing_score",
            "comparator_name": "comparator",
        }
        attr = aliases.get(key, key)
        if hasattr(self, attr):
            return getattr(self, attr)
        raise KeyError(key)


@dataclass(frozen=True)
class SkippedProperty:
    """A configured property/candidate that did not participate in the score.

    These entries explain the "what was not computed" part of the request.
    They carry no weight in the reconstruction and are never zero matches.
    """

    property: Optional[str]
    reason: str
    detail: str
    configured_weight: Optional[float] = None
    configured_comparator: Optional[str] = None
    kind: str = "attribute"

    def to_dict(self):
        return _dataclass_to_dict(self)

    def __getitem__(self, key):
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)


@dataclass(frozen=True)
class ReferenceMatch:
    """One compared pair of reference identifiers (a dereference attempt)."""

    lhs_ref: Optional[str]
    rhs_ref: Optional[str]
    match_score: float
    status: str
    comparator: str = ""
    lhs_found: Optional[bool] = None
    rhs_found: Optional[bool] = None
    types_match: bool = True
    score_100: float = 0.0
    selected_best: bool = False
    detail: str = ""
    explanation: Optional["SimilarityExplanation"] = None

    def to_dict(self):
        return _dataclass_to_dict(self)

    def __getitem__(self, key):
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)


@dataclass(frozen=True)
class ReferenceEvidence:
    """Provenance for a reference-valued property check.

    States where the evidence came from (datastore de-reference, revision
    maximisation, or identifier-only fallback) and which reference content
    did not participate.
    """

    property: str
    resolution: str
    aggregate_score: float
    comparator: str = "reference_check"
    datastore_available: bool = False
    datastore_sources: dict = field(default_factory=dict)
    aggregation: str = ""
    pairs: tuple = ()
    not_participating: tuple = ()
    details: dict = field(default_factory=dict)

    def to_dict(self):
        return _dataclass_to_dict(self)

    def __getitem__(self, key):
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)


@dataclass(frozen=True)
class SimilarityExplanation(collections.abc.Mapping):
    """Full, reconstructable explanation of one STIX entity similarity call.

    The object supports both attribute access (``explanation.score``) and
    mapping access (``explanation["score"]`` / ``dict(explanation)``), and
    :meth:`to_dict` / :meth:`to_text` for serialization and analyst reports.
    """

    obj1_type: str
    obj2_type: str
    obj1_id: Optional[str]
    obj2_id: Optional[str]
    score: float
    matching_score: float
    sum_weights: float
    threshold: Optional[float]
    equivalent: Optional[bool]
    recommendation: str
    margin: Optional[float]
    contributions: tuple
    not_participating: tuple
    reference_evidence: tuple
    prop_scores: dict
    parameters: dict
    weight_configuration: dict
    reconciliation: dict
    notes: tuple

    def __iter__(self):
        return iter(self.__dataclass_fields__)

    def __len__(self):
        return len(self.__dataclass_fields__)

    @property
    def similarity_score(self):
        """The 0-100 score returned by the existing scoring entry point."""
        return self.score

    @property
    def passed_threshold(self):
        return self.equivalent

    @property
    def merge_recommended(self):
        """``True``/``False`` for evidence-backed verdicts; ``None`` when no
        property participated (insufficient evidence to recommend either way)."""
        if self.recommendation == "insufficient_evidence":
            return None
        return self.equivalent

    def to_dict(self):
        return _dataclass_to_dict(self)

    def as_dict(self):
        return self.to_dict()

    def to_text(self):
        return render_similarity_explanation(self)

    def render(self):
        return self.to_text()

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __getitem__(self, key):
        aliases = {
            "type": "obj1_type",
            "object_type": "obj1_type",
            "id": "obj1_id",
            "score": "score",
            "similarity_score": "score",
            "total_score": "score",
            "final_score": "score",
            "score_100": "score",
            "threshold": "threshold",
            "equivalent": "equivalent",
            "passed": "equivalent",
            "threshold_passed": "equivalent",
            "passed_threshold": "equivalent",
            "is_equivalent": "equivalent",
            "is_merge": "equivalent",
            "merge": "equivalent",
            "merge_recommended": "merge_recommended",
            "recommendation": "recommendation",
            "merge_decision": "recommendation",
            "decision": "recommendation",
            "margin": "margin",
            "contributions": "contributions",
            "property_contributions": "contributions",
            "attribute_contributions": "contributions",
            "property_details": "contributions",
            "properties": "contributions",
            "rows": "contributions",
            "participating_properties": "contributions",
            "participating_attributes": "contributions",
            "not_participating": "not_participating",
            "skipped": "not_participating",
            "skipped_properties": "not_participating",
            "excluded": "not_participating",
            "excluded_properties": "not_participating",
            "reference_evidence": "reference_evidence",
            "evidence": "reference_evidence",
            "references": "reference_evidence",
            "prop_scores": "prop_scores",
            "parameters": "parameters",
            "reconciliation": "reconciliation",
            "notes": "notes",
        }
        if key in aliases:
            return getattr(self, aliases[key])
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def __contains__(self, key):
        try:
            self[key]
        except KeyError:
            return False
        return True


def _dataclass_to_dict(obj):
    """Recursively convert explanation dataclasses/tuples to plain JSON types."""
    if hasattr(obj, "__dataclass_fields__"):
        return {
            key: _dataclass_to_dict(getattr(obj, key))
            for key in obj.__dataclass_fields__
        }
    if isinstance(obj, dict):
        return {str(k): _dataclass_to_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_dataclass_to_dict(v) for v in obj]
    return obj


def _datastore_description(ds):
    if ds is None:
        return None
    description = {
        "class": type(ds).__name__,
        "module": type(ds).__module__,
    }
    ds_id = getattr(ds, "id", None)
    if ds_id is not None:
        description["id"] = ds_id
    return description


def _build_reference_match(match_evidence, datastore_info):
    """Build one :class:`ReferenceMatch` from a recorded single-ref evidence dict."""
    child_frames = match_evidence.get("child_frames") or []
    nested = None
    if child_frames:
        nested = _build_explanation_from_frame(
            child_frames[0],
            threshold=None,
            parameters={"nested": True, "depth": getattr(child_frames[0], "depth", None)},
            weight_configuration=None,
            datastore_info=datastore_info,
            include_values=True,
        )

    resolution = match_evidence.get("resolution", "unknown")
    comparator = {
        "datastore_dereference": "reference_check",
        "versioned_dereference": "_versioned_checks + reference_check",
        "unresolved_in_datastore": "reference_check",
        "type_mismatch": "reference_check",
        "type_not_configured": "reference_check",
        "id_exact_fallback": "exact_match",
        "id_list_fallback": "partial_list_based",
        "id_list_overlap": "partial_list_based",
        "id_list_no_overlap": "partial_list_based",
    }.get(resolution, resolution)

    detail_parts = []
    if resolution == "datastore_dereference":
        detail_parts.append(
            "Both references were resolved in the supplied datastores and "
            "the referenced objects were compared recursively."
        )
    elif resolution == "unresolved_in_datastore":
        missing = []
        if not match_evidence.get("lhs_found", True):
            missing.append(match_evidence.get("lhs_ref"))
        if not match_evidence.get("rhs_found", True):
            missing.append(match_evidence.get("rhs_ref"))
        detail_parts.append(
            "Datastore lookup did not return %s; under the existing reference "
            "rule this edge scores 0. This is missing evidence, not a matched "
            "contradiction." % (" and ".join(str(m) for m in missing) or "a reference")
        )
    elif resolution in ("type_mismatch", "type_not_configured"):
        detail_parts.append(
            "Reference types %r vs %r could not be compared by the reference "
            "algorithm." % (match_evidence.get("type1"), match_evidence.get("type2"))
        )
    elif resolution.startswith("id_"):
        detail_parts.append("Compared by identifier only; no referenced object content was evaluated.")

    return ReferenceMatch(
        lhs_ref=match_evidence.get("lhs_ref"),
        rhs_ref=match_evidence.get("rhs_ref"),
        match_score=float(match_evidence.get("score", 0.0) or 0.0),
        status=resolution,
        comparator=comparator,
        lhs_found=match_evidence.get("lhs_found"),
        rhs_found=match_evidence.get("rhs_found"),
        types_match=(resolution not in ("type_mismatch", "type_not_configured")),
        score_100=float(match_evidence.get("score", 0.0) or 0.0) * 100.0,
        detail=" ".join(detail_parts),
        explanation=nested,
    )


def _build_reference_evidence(property_name, evidence, datastore_info):
    """Convert a raw trace evidence dict into a public ReferenceEvidence."""
    if not evidence:
        return None

    resolution = evidence.get("resolution", "unknown")
    pairs = []
    not_participating = []
    details = {}

    if evidence.get("kind") == "versioned" or (
        evidence.get("kind") == "single_ref" and resolution == "versioned_dereference"
    ):
        version_evidence = evidence.get("version_evidence") or evidence
        candidates = version_evidence.get("candidates") or []
        chosen = version_evidence.get("chosen") or {}
        for candidate in candidates:
            candidate_ev = {
                "lhs_ref": candidate.get("lhs_id"),
                "rhs_ref": candidate.get("rhs_id"),
                "score": float(candidate.get("value", 0.0)) / 100.0,
                "resolution": "version_candidate",
                "lhs_found": True,
                "rhs_found": True,
                "child_frames": candidate.get("child_frames") or [],
            }
            match = _build_reference_match(candidate_ev, datastore_info)
            # _versioned_checks keeps the first pair whose value is the max;
            # identify the winning revision by the recorded maximised value.
            selected = (
                chosen.get("value") is not None
                and float(candidate.get("value", 0.0)) == float(chosen.get("value"))
            )
            pairs.append(ReferenceMatch(
                lhs_ref=match.lhs_ref, rhs_ref=match.rhs_ref,
                match_score=match.match_score, status="version_candidate",
                comparator=match.comparator, lhs_found=True, rhs_found=True,
                score_100=match.score_100, selected_best=selected,
                explanation=match.explanation,
                detail="One stored revision pair tried by versioning_checks.",
            ))
        aggregate = float(evidence.get("score", version_evidence.get("aggregate", 0.0)) or 0.0)
        aggregation = (
            "versioning_checks queried every stored revision of each "
            "reference and kept the maximum nested similarity; the chosen "
            "pair scores %.4f (0-1)." % aggregate
        )
        if chosen:
            details["chosen"] = chosen

    elif evidence.get("kind") == "list_refs":
        for pair in evidence.get("pairs", []):
            pair_evidence = pair.get("evidence")
            if pair_evidence is not None:
                match = _build_reference_match(pair_evidence, datastore_info)
            else:
                match = _build_reference_match({
                    "lhs_ref": pair.get("lhs_ref"),
                    "rhs_ref": pair.get("rhs_ref"),
                    "score": pair.get("score", 0.0),
                    "resolution": resolution,
                    "child_frames": [],
                }, datastore_info)
            best = evidence.get("best") or {}
            selected = False
            if match.lhs_ref in best:
                selected = best[match.lhs_ref].get("matched") == match.rhs_ref
            if match.rhs_ref in best:
                selected = selected or best[match.rhs_ref].get("matched") == match.lhs_ref
            pairs.append(ReferenceMatch(
                lhs_ref=match.lhs_ref, rhs_ref=match.rhs_ref,
                match_score=match.match_score, status=match.status,
                comparator=match.comparator, lhs_found=match.lhs_found,
                rhs_found=match.rhs_found, types_match=match.types_match,
                score_100=match.score_100, selected_best=selected,
                detail=match.detail, explanation=match.explanation,
            ))
        for excluded in evidence.get("excluded_refs", []):
            not_participating.append(excluded)
        if "overlap" in evidence:
            details["overlap"] = evidence["overlap"]
        best = evidence.get("best")
        total_sum = evidence.get("total_sum")
        denominator = evidence.get("denominator")
        aggregate = float(evidence.get("aggregate", 0.0) or 0.0)
        if best is not None:
            details["best_matches"] = best
            aggregation = (
                "Pairs of same-typed references were compared; each unique "
                "reference keeps its best counterpart. The list score is "
                "sum(best scores per unique reference) / number of unique "
                "references = %s / %s = %.4f."
                % (total_sum, denominator, aggregate)
            )
        else:
            aggregation = evidence.get("aggregation", "")
    else:
        # Single reference (dereferenced / unresolved / type issue) or a
        # fallback evidence dict carrying its own synthetic pair list.
        raw_pairs = evidence.get("pairs")
        if raw_pairs:
            for pair_evidence in raw_pairs:
                pairs.append(_build_reference_match(pair_evidence, datastore_info))
        else:
            pairs.append(_build_reference_match(evidence, datastore_info))
        aggregate = float(evidence.get("score", 0.0) or 0.0)
        aggregation = evidence.get("aggregation", "") or (
            "Single reference comparison with result %.4f." % aggregate
        )
        if evidence.get("overlap"):
            details["overlap"] = evidence["overlap"]

    datastore_sources = {}
    if datastore_info:
        datastore_sources = {
            "ds1": datastore_info.get("ds1"),
            "ds2": datastore_info.get("ds2"),
        }

    default_datastore_available = resolution in (
        "datastore_dereference",
        "versioned_dereference",
        "unresolved_in_datastore",
    )

    return ReferenceEvidence(
        property=property_name,
        resolution=resolution,
        aggregate_score=aggregate,
        comparator="list_reference_check" if evidence.get("kind") == "list_refs"
        else "reference_check",
        datastore_available=bool(
            evidence.get("datastore_available", default_datastore_available)
        ),
        datastore_sources=datastore_sources,
        aggregation=aggregation,
        pairs=tuple(pairs),
        not_participating=tuple(not_participating),
        details=details,
    )


def _build_explanation_from_frame(frame, *, threshold, parameters,
                                  weight_configuration, datastore_info,
                                  include_values=True, legacy_prop_scores=None,
                                  entry_score=None):
    """Build a public :class:`SimilarityExplanation` from one trace frame."""
    contributions = []
    reference_evidence = []

    total_weight = sum(float(row["weight"]) for row in frame.rows)
    total_contribution = sum(float(row["contributing_score"]) for row in frame.rows)

    for row in frame.rows:
        weight = float(row["weight"])
        contributing = float(row["contributing_score"])
        evidence = None
        if row.get("evidence"):
            evidence = _build_reference_evidence(
                row["property"], row["evidence"], datastore_info,
            )
            reference_evidence.append(evidence)

        contributions.append(PropertyContribution(
            property=row["property"],
            weight=weight,
            match_score=float(row["component_score"]),
            contributing_score=contributing,
            comparator=row["comparator"],
            configured_comparator=row.get("configured_comparator"),
            check_type=row.get("check_type"),
            lhs_value=row.get("lhs_value") if include_values else None,
            rhs_value=row.get("rhs_value") if include_values else None,
            weight_share=(weight / total_weight) if total_weight > 0 else 0.0,
            contribution_share=(contributing / total_contribution)
            if total_contribution > 0 else 0.0,
            evidence=evidence,
            custom_method=bool(row.get("custom_method", False)),
        ))

    skipped = tuple(
        SkippedProperty(
            property=rec.get("property"),
            reason=rec.get("reason", "not_participating"),
            detail=rec.get("detail", ""),
            configured_weight=rec.get("configured_weight"),
            configured_comparator=rec.get("configured_comparator"),
            kind=rec.get("kind", "attribute"),
        )
        for rec in frame.skipped
    )

    totals = frame.totals or {
        "matching_score": total_contribution,
        "sum_weights": total_weight,
        "score": (total_contribution / total_weight * 100.0) if total_weight > 0 else 0.0,
    }
    if legacy_prop_scores and legacy_prop_scores.get("matching_score") is not None:
        matching_score = float(legacy_prop_scores["matching_score"])
        sum_weights = float(legacy_prop_scores["sum_weights"])
    else:
        matching_score = float(totals["matching_score"])
        sum_weights = float(totals["sum_weights"])
    score = float(entry_score) if entry_score is not None else float(totals["score"])

    score_from_rows = (
        total_contribution / total_weight * 100.0 if total_weight > 0 else 0.0
    )
    difference = abs(score_from_rows - score)
    reconciliation = {
        "formula": "score = sum(weight_i * match_i) / sum(weight_i) * 100",
        "sum_of_contributing_scores": total_contribution,
        "sum_of_weights": total_weight,
        "matching_score": matching_score,
        "sum_weights": sum_weights,
        "score_from_contributions": score_from_rows,
        "score_from_entry": score,
        "absolute_difference": difference,
        "reconciles": difference <= 1e-9 * max(1.0, abs(score)),
        "participating_property_count": len(contributions),
        "not_participating_count": len(skipped),
    }

    if threshold is None:
        equivalent = None
        margin = None
        recommendation = "explained"
    else:
        equivalent = bool(score >= threshold)
        margin = score - float(threshold)
        if not contributions or sum_weights <= 0:
            recommendation = "insufficient_evidence"
        else:
            recommendation = "merge" if equivalent else "do_not_merge"

    notes = [
        "The %d participating property row(s) are exactly the accumulations "
        "of object_similarity(); their weighted contributions sum to "
        "matching_score=%.6f over sum_weights=%.6f and reproduce the entry "
        "score %.6f (reconciles=%s)."
        % (len(contributions), matching_score, sum_weights, score,
           reconciliation["reconciles"]),
        "Properties absent from either submission are listed in "
        "not_participating and excluded from the weight denominator; missing "
        "information is never counted as a zero match or as opposing evidence.",
        "This explanation was produced from a fresh per-comparison trace; it "
        "shares no mutable state with any previous or following comparison.",
    ]
    unresolved = [
        match for evidence in reference_evidence for match in evidence.pairs
        if match.status == "unresolved_in_datastore"
    ]
    if unresolved:
        notes.append(
            "%d reference pair(s) could not be resolved in the supplied "
            "datastores and follow the existing reference rule (edge score "
            "0). See the reference evidence for the missing ids; this is "
            "reported transparently rather than hidden." % len(unresolved)
        )
    fallback_modes = sorted({
        ev.resolution for ev in reference_evidence
        if ev.resolution.startswith("id_")
    })
    if fallback_modes:
        notes.append(
            "Reference comparison ran in identifier-only fallback mode (%s) "
            "because no usable datastore was provided; referenced object "
            "content did not participate." % ", ".join(fallback_modes)
        )

    return SimilarityExplanation(
        obj1_type=frame.type_name,
        obj2_type=frame.type_name,
        obj1_id=frame.lhs_id,
        obj2_id=frame.rhs_id,
        score=score,
        matching_score=matching_score,
        sum_weights=sum_weights,
        threshold=threshold,
        equivalent=equivalent,
        recommendation=recommendation,
        margin=margin,
        contributions=tuple(contributions),
        not_participating=skipped,
        reference_evidence=tuple(reference_evidence),
        prop_scores=dict(legacy_prop_scores) if legacy_prop_scores is not None else {},
        parameters=parameters or {},
        weight_configuration=weight_configuration or {},
        reconciliation=reconciliation,
        notes=tuple(notes),
    )


def _sanitize_weight_configuration(weight_dict):
    """Return a JSON-safe view of the effective weight configuration."""
    resolved = WEIGHTS.copy()
    if weight_dict:
        resolved.update(weight_dict)

    sanitized = {}
    for type_name, config in resolved.items():
        if type_name == "_internal" or not isinstance(config, dict):
            continue
        entry = {}
        for key, value in config.items():
            if (
                isinstance(value, tuple) and len(value) == 2
                and isinstance(value[0], (int, float))
                and callable(value[1])
            ):
                entry[key] = {
                    "weight": value[0],
                    "comparator": getattr(value[1], "__name__", repr(value[1])),
                }
            elif key == "method" and callable(value):
                entry[key] = {"method": getattr(value, "__name__", repr(value))}
            elif isinstance(value, (str, int, float, bool)) or value is None:
                entry[key] = value
            else:
                entry[key] = repr(value)
        sanitized[type_name] = entry
    return sanitized


def explain_object_similarity(
    obj1, obj2, prop_scores=None, threshold=70, ds1=None, ds2=None,
    ignore_spec_version=False, versioning_checks=False,
    max_depth=1, include_values=True, **weight_dict
):
    """Explain an :func:`object_similarity` comparison.

    The comparison is executed by the same scoring loop as the existing entry
    point (with a passive trace recorder), so the returned
    :class:`SimilarityExplanation` always agrees with the numeric score
    :func:`object_similarity` would return for the same arguments. Every
    property that actually participated is listed with its weight, unweighted
    match ratio and weighted contribution; those rows reconstruct
    ``score = sum(weight * match) / sum(weight) * 100`` and the threshold
    verdict ``score >= threshold``.

    Properties missing on either object are reported separately in
    ``not_participating`` and never enter the denominator. Reference-valued
    properties carry :class:`ReferenceEvidence` describing where the evidence
    came from (datastore de-reference, revision maximisation or identifier
    fallback) and which references/content did not participate.

    Each call uses a fresh trace and fresh default ``prop_scores``; consecutive
    comparisons are fully independent.

    Args:
        obj1: A stix2 object instance (or mapping).
        obj2: A stix2 object instance (or mapping) of the same type/spec.
        prop_scores (optional): A caller-owned dict to also receive the legacy
            per-property scores. A fresh dict is used when omitted.
        threshold: Threshold in ``[0, 100]`` used for the merge/equivalence
            verdict, mirroring :func:`object_equivalence` (default 70).
        ds1, ds2: Optional datastores used to de-reference ``*_ref`` properties.
        ignore_spec_version: Skip the STIX 2.0/2.1 spec-version check.
        versioning_checks: Consider multiple stored revisions and keep the best.
        max_depth: Maximum recursion depth for reference de-referencing.
        include_values: Include the raw compared property values in rows.
        weight_dict: Weight/comparator overrides, exactly as for
            :func:`object_similarity`.

    Returns:
        SimilarityExplanation: Structured, reconstructable explanation.
    """
    trace = _Trace()
    legacy_prop_scores = {} if prop_scores is None else prop_scores

    entry_score = object_similarity(
        obj1, obj2, legacy_prop_scores, ds1, ds2, ignore_spec_version,
        versioning_checks, max_depth, _trace=trace, **weight_dict,
    )

    # The root frame is the first frame pushed by the top-level call.
    root_frame = trace.frames[0] if trace.frames else None
    if root_frame is None:  # pragma: no cover - defensive; validation raises first
        raise RuntimeError("Similarity comparison produced no trace frame.")

    datastore_info = {
        "ds1": _datastore_description(ds1),
        "ds2": _datastore_description(ds2),
    }
    parameters = {
        "threshold": threshold,
        "ignore_spec_version": ignore_spec_version,
        "versioning_checks": versioning_checks,
        "max_depth": max_depth,
        "include_values": include_values,
        "weight_overrides": sorted(weight_dict.keys()),
        "datastores": datastore_info,
    }

    explanation = _build_explanation_from_frame(
        root_frame,
        threshold=threshold,
        parameters=parameters,
        weight_configuration=_sanitize_weight_configuration(weight_dict),
        datastore_info=datastore_info,
        include_values=include_values,
        legacy_prop_scores=legacy_prop_scores,
        entry_score=float(entry_score),
    )

    return explanation


def explain_object_equivalence(
    obj1, obj2, prop_scores=None, threshold=70, ds1=None, ds2=None,
    ignore_spec_version=False, versioning_checks=False,
    max_depth=1, include_values=True, **weight_dict
):
    """Explain an :func:`object_equivalence` threshold decision.

    This is :func:`explain_object_similarity` with the same signature as
    :func:`object_equivalence`; the returned explanation's ``equivalent``
    attribute is exactly the boolean :func:`object_equivalence` would return
    (``score >= threshold``).
    """
    return explain_object_similarity(
        obj1, obj2, prop_scores=prop_scores, threshold=threshold, ds1=ds1,
        ds2=ds2, ignore_spec_version=ignore_spec_version,
        versioning_checks=versioning_checks, max_depth=max_depth,
        include_values=include_values, **weight_dict,
    )


# Descriptive aliases for callers that prefer a behavior-oriented name.
explain_similarity = explain_object_similarity
explain = explain_object_similarity
object_similarity_explanation = explain_object_similarity
explain_entity_similarity = explain_object_similarity


def _format_table(headers, rows):
    widths = [len(str(header)) for header in headers]
    str_rows = []
    for row in rows:
        str_row = ["" if cell is None else str(cell) for cell in row]
        str_rows.append(str_row)
        for i, cell in enumerate(str_row):
            widths[i] = max(widths[i], len(cell))
    lines = [
        "  ".join(str(header).ljust(widths[i]) for i, header in enumerate(headers)),
        "  ".join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in str_rows:
        lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def render_similarity_explanation(explanation):
    """Render a :class:`SimilarityExplanation` as a plain-text analyst report.

    The report leads with the merge verdict and the score reconstruction,
    lists every participating attribute with its weight contribution, details
    reference evidence/provenance, and finishes with the properties and
    references that did not participate.
    """
    e = explanation
    lines = []
    lines.append("STIX entity similarity explanation")
    lines.append("=" * 38)
    lines.append(
        "Objects: %s %s  <->  %s %s"
        % (e.obj1_type, e.obj1_id or "(no id)", e.obj2_type, e.obj2_id or "(no id)")
    )
    lines.append("")

    if e.recommendation == "merge":
        verdict = "MERGE RECOMMENDED (equivalent)"
    elif e.recommendation == "do_not_merge":
        verdict = "DO NOT MERGE (below threshold)"
    elif e.recommendation == "insufficient_evidence":
        verdict = "INSUFFICIENT EVIDENCE (no attribute participated)"
    else:
        verdict = "EXPLAINED"
    lines.append("Score: %.4f / 100" % e.score)
    if e.threshold is not None:
        lines.append(
            "Threshold: %s  ->  score >= threshold: %s  (margin %+.4f)"
            % (e.threshold, e.equivalent, e.margin if e.margin is not None else 0.0)
        )
    lines.append("Verdict: %s" % verdict)
    lines.append("")
    lines.append("Score reconstruction from participating attributes:")
    lines.append(
        "  matching_score = sum(weight * match_ratio) = %.6f" % e.matching_score
    )
    lines.append("  sum_weights    = sum(weight)              = %.6f" % e.sum_weights)
    if e.sum_weights > 0:
        lines.append(
            "  score          = matching_score / sum_weights * 100 = %.4f" % e.score
        )
    lines.append("  reconciliation = %s (max abs diff %.3g)" % (
        "OK" if e.reconciliation.get("reconciles") else "MISMATCH",
        e.reconciliation.get("absolute_difference", 0.0),
    ))
    lines.append("")

    if e.contributions:
        lines.append("Participating attributes and weight contributions:")
        rows = []
        for c in e.contributions:
            rows.append((
                c.property,
                c.comparator,
                ("%.2f" % c.weight),
                ("%.4f" % c.match_score),
                ("%.4f" % c.contributing_score),
                ("%.1f%%" % (c.weight_share * 100.0)),
            ))
        lines.append(_format_table(
            ["property", "comparator", "weight", "match_ratio", "contribution", "weight_share"],
            rows,
        ))
        lines.append("")
        lines.append(
            "Check: sum(contribution) = %.6f == matching_score %.6f; "
            "sum(weight) = %.6f == sum_weights %.6f."
            % (
                sum(c.contributing_score for c in e.contributions),
                e.matching_score,
                sum(c.weight for c in e.contributions),
                e.sum_weights,
            )
        )
        lines.append("")
    else:
        lines.append("No attribute participated in the comparison.")
        lines.append("")

    if e.reference_evidence:
        lines.append("Reference comparisons - evidence provenance:")
        for evidence in e.reference_evidence:
            lines.append("")
            lines.append(
                "  Property '%s' via %s — resolution: %s (aggregate %.4f)"
                % (evidence.property, evidence.comparator, evidence.resolution,
                   evidence.aggregate_score)
            )
            if evidence.datastore_sources:
                sources = ", ".join(
                    "%s=%s" % (side, (src or {}).get("class", "none")
                               if isinstance(src, dict) else src)
                    for side, src in evidence.datastore_sources.items()
                )
                lines.append("    Datastore sources: %s" % sources)
            if evidence.aggregation:
                lines.append("    Aggregation: %s" % evidence.aggregation)
            pair_rows = []
            for match in evidence.pairs:
                pair_rows.append((
                    match.lhs_ref or "-",
                    match.rhs_ref or "-",
                    match.status,
                    ("%.3f" % match.match_score),
                    ("yes" if match.selected_best else ""),
                    ("found" if match.lhs_found else
                     ("missing" if match.lhs_found is False else "n/a")),
                    ("found" if match.rhs_found else
                     ("missing" if match.rhs_found is False else "n/a")),
                ))
            if pair_rows:
                for table_line in _format_table(
                    ["lhs_ref", "rhs_ref", "status", "score", "best", "lhs_store", "rhs_store"],
                    pair_rows,
                ).splitlines():
                    lines.append("    " + table_line)
            for excluded in evidence.not_participating:
                if isinstance(excluded, dict):
                    lines.append(
                        "    Not participating: %s (%s) — %s"
                        % (excluded.get("ref"), excluded.get("reason"),
                           excluded.get("detail"))
                    )
                else:
                    lines.append("    Not participating: %s" % excluded)
            for match in evidence.pairs:
                if match.explanation is not None:
                    nested_text = render_similarity_explanation(match.explanation)
                    for nested_line in nested_text.splitlines():
                        lines.append("      | " + nested_line if nested_line else "      |")
        lines.append("")

    if e.not_participating:
        lines.append("Configured content that did NOT participate:")
        for item in e.not_participating:
            weight = (
                " [weight %s, %s]" % (item.configured_weight, item.configured_comparator)
                if item.configured_weight is not None else ""
            )
            lines.append(
                "  - %s (%s)%s: %s"
                % (item.property or "<type>", item.reason, weight, item.detail)
            )
        lines.append("")

    lines.append("Notes:")
    for note in e.notes:
        lines.append("  * " + note)

    return "\n".join(lines)


render_explanation = render_similarity_explanation
