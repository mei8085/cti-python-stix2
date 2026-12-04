"""Multilingual reading views over STIX 2.1 content.

Translations of a STIX object typically arrive later than the original
object, and the object may have been revised in the meantime.  A
``language-content`` object declares which object it translates
(``object_ref``) and which revision of that object its content is based
on (``object_modified``).  This module uses that declared identity and
revision timestamp to anchor each translation to the exact version of
the referenced object it belongs to, and builds a read-only *view* for
reading the intelligence in a given language.

The view only overrides the properties the translation actually
provides; every other property still comes from the corresponding
original version.  A translation which cannot be associated with the
correct version (its ``object_modified`` is missing, or no stored
version has that ``modified`` timestamp) is reported as an association
failure via :attr:`LanguageView.unmatched_translations` and its content
is *never* applied on top of newer material.

Views are pure read-time constructs: the objects held in the
DataStore/DataSource are never modified, and the existing per-object
retrieval interface (``get()``, ``all_versions()``, ``query()``) is
unaffected.
"""

import collections.abc
import datetime as dt
import itertools

from .datastore.filters import Filter
from .serialization import serialize as _serialize
from .utils import parse_into_datetime

#: Association failure reasons used by :class:`UnmatchedTranslation`.
#: The translation does not declare which revision of the object its
#: content is based on, so the correct original version cannot be located.
MISSING_OBJECT_MODIFIED = "missing-object-modified"
#: The translation declares a revision timestamp, but no stored version
#: of the referenced object has that ``modified`` value.
NO_MATCHING_VERSION = "no-matching-version"

#: Marking properties whose values are combined (unioned) across the
#: original object and the applied translations, so that the sharing
#: restrictions of both are preserved in the view.
_MARKING_PROPERTIES = ("object_marking_refs", "granular_markings")


def _as_datetime(value):
    """Best-effort conversion of a STIX timestamp value to a datetime.

    Returns None if the value cannot be interpreted as a timestamp.
    """
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value
    try:
        return parse_into_datetime(value)
    except (TypeError, ValueError):
        return None


def _version_key(stix_obj):
    """Sort key for object versions: by 'modified', falling back to 'created'."""
    return _as_datetime(stix_obj.get("modified")) \
        or _as_datetime(stix_obj.get("created")) \
        or dt.datetime.min.replace(tzinfo=dt.timezone.utc)


class UnmatchedTranslation:
    """Record of a translation which could not be associated with the
    correct version of the object it translates.

    Its translated content is not applied to any view; it is surfaced so
    the association failure is visible to the analyst instead of being
    silently layered onto newer material.

    Attributes:
        language_content: The ``language-content`` STIX object which
            could not be associated.
        language (str): The language code which was requested.
        reason (str): One of ``MISSING_OBJECT_MODIFIED`` or
            ``NO_MATCHING_VERSION``.
    """

    def __init__(self, language_content, language, reason):
        self.language_content = language_content
        self.language = language
        self.reason = reason

    @property
    def id(self):
        """The id of the unmatched ``language-content`` object."""
        return self.language_content.get("id")

    @property
    def object_ref(self):
        """The id of the object the translation claims to translate."""
        return self.language_content.get("object_ref")

    @property
    def object_modified(self):
        """The revision timestamp the translation declared (or None)."""
        return self.language_content.get("object_modified")

    def __repr__(self):
        return (
            "%s(id=%r, language=%r, reason=%r)"
            % (self.__class__.__name__, self.id, self.language, self.reason)
        )


class LanguageView(collections.abc.Mapping):
    """A read-only view of one version of a STIX object in one language.

    Property lookups first consult the translated content provided by
    the matched ``language-content`` object(s); anything they do not
    provide is read from the original object version the translation was
    anchored to.  ``object_marking_refs`` and ``granular_markings`` are
    the union of the original object's and the applied translations'
    markings, so the sharing restrictions of both are preserved.

    The view supports the same mapping-style access as STIX objects
    (``view["name"]``, ``view.get("name")``, ``"name" in view``,
    iteration, ``len()``) as well as attribute access (``view.name``).
    It never modifies the underlying stored objects.

    Attributes:
        base_object: The original object version the view is anchored to.
        language (str): The language code of this view.
        translations (tuple): The matched ``language-content`` objects
            whose content is applied by this view.
        unmatched_translations (tuple): :class:`UnmatchedTranslation`
            records for translations of this language which could not be
            associated with the correct version.
    """

    def __init__(self, base_object, language, translations=(),
                 unmatched=(), latest_version=None):
        self._base_object = base_object
        self._language = language
        self._translations = tuple(translations)
        self._unmatched = tuple(unmatched)
        self._latest_version = latest_version \
            if latest_version is not None else base_object

        # Merge the content this language actually provides; when several
        # translations apply, the most recently modified one wins per
        # property.
        overlay = {}
        for lc in sorted(self._translations, key=_version_key):
            overlay.update(lc["contents"][language])
        self._overlay = overlay

    @property
    def base_object(self):
        """The original object version this view is anchored to."""
        return self._base_object

    @property
    def language(self):
        """The language code of this view."""
        return self._language

    @property
    def translations(self):
        """The matched ``language-content`` objects applied by this view."""
        return self._translations

    @property
    def unmatched_translations(self):
        """Translations of this language whose association failed."""
        return self._unmatched

    @property
    def is_translated(self):
        """True if any translated content is applied by this view."""
        return bool(self._overlay)

    @property
    def is_latest_version(self):
        """True if the view is anchored to the latest known version of the
        object; False if the translation corresponds to an older revision
        of the facts."""
        return (
            self._base_object.get("id") == self._latest_version.get("id")
            and _version_key(self._base_object)
            == _version_key(self._latest_version)
        )

    def _combined_markings(self, prop_name):
        """Union of a marking property over the original object and the
        applied translations, preserving order and dropping duplicates."""
        combined = []
        for obj in itertools.chain((self._base_object,), self._translations):
            for marking in obj.get(prop_name, []):
                if marking not in combined:
                    combined.append(marking)
        return combined

    def __getitem__(self, key):
        if key in self._overlay:
            return self._overlay[key]
        if key in _MARKING_PROPERTIES:
            combined = self._combined_markings(key)
            if combined:
                return combined
        return self._base_object[key]

    def __iter__(self):
        seen = set()
        for key in self._base_object:
            seen.add(key)
            yield key
        for key in _MARKING_PROPERTIES:
            if key not in seen and self._combined_markings(key):
                seen.add(key)
                yield key
        for key in self._overlay:
            if key not in seen:
                yield key

    def __len__(self):
        return sum(1 for _ in self)

    # Handle attribute access just like key access, as STIX objects do.
    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(
                "'%s' object has no attribute '%s'"
                % (self.__class__.__name__, name),
            )
        try:
            return self[name]
        except KeyError:
            raise AttributeError(
                "'%s' object has no attribute '%s'"
                % (self.__class__.__name__, name),
            )

    def __setattr__(self, name, value):
        if not name.startswith("_"):
            raise AttributeError(
                "LanguageView is read-only; cannot set '%s'" % name,
            )
        super(LanguageView, self).__setattr__(name, value)

    def serialize(self, pretty=False, **kwargs):
        """Serialize the merged view (translated content plus original
        version data) to a JSON string."""
        return _serialize(dict(self), pretty=pretty, **kwargs)

    def __str__(self):
        return self.serialize()

    def __repr__(self):
        return (
            "%s(id=%r, language=%r, modified=%r, translated=%r)"
            % (
                self.__class__.__name__,
                self._base_object.get("id"),
                self._language,
                self._base_object.get("modified"),
                self.is_translated,
            )
        )


def _find_version(versions, object_modified):
    """Locate the version whose 'modified' exactly matches the revision
    timestamp declared by a translation."""
    target = _as_datetime(object_modified)
    if target is None:
        return None
    for version in versions:
        if _as_datetime(version.get("modified")) == target:
            return version
    return None


def get_language_view(source, stix_id, language):
    """Build a multilingual reading view of a STIX object.

    Each ``language-content`` object which provides the requested
    language is anchored to the version of the referenced object whose
    ``modified`` exactly matches the translation's declared
    ``object_modified``.  The view is anchored to the newest version
    which has a usable translation; if none of the translations can be
    associated with a stored version, the view falls back to the latest
    version *without* applying any translated content, and the failures
    are reported via ``view.unmatched_translations``.

    Args:
        source: A DataStore, DataSource, or any object providing
            ``all_versions(stix_id)`` and ``query(filters)``.
        stix_id (str): The id of the STIX object to read.
        language (str): The language code to read it in, e.g. ``"de"``.

    Returns:
        LanguageView: The reading view, or None if no version of the
            requested object exists in the source.
    """
    versions = list(source.all_versions(stix_id))
    if not versions:
        return None

    versions.sort(key=_version_key)
    latest_version = versions[-1]

    translations = source.query([
        Filter("type", "=", "language-content"),
        Filter("object_ref", "=", stix_id),
    ])

    matched = []  # list of (language_content, version it was anchored to)
    unmatched = []
    for lc in translations:
        contents = lc.get("contents", {})
        if language not in contents:
            # This translation does not provide the requested language.
            continue

        object_modified = lc.get("object_modified")
        if object_modified is None:
            unmatched.append(
                UnmatchedTranslation(lc, language, MISSING_OBJECT_MODIFIED),
            )
            continue

        target = _find_version(versions, object_modified)
        if target is None:
            unmatched.append(
                UnmatchedTranslation(lc, language, NO_MATCHING_VERSION),
            )
        else:
            matched.append((lc, target))

    if matched:
        # Anchor the view to the newest version which has a usable
        # translation, so the analyst reads the most recent revision of
        # the facts available in their language.
        anchor = max(
            (target for _, target in matched),
            key=_version_key,
        )
        applied = [lc for lc, target in matched if target is anchor]
    else:
        # No usable translation: show the latest version untranslated.
        # Failed translations are reported, never applied.
        anchor = latest_version
        applied = []

    return LanguageView(
        anchor,
        language,
        translations=applied,
        unmatched=unmatched,
        latest_version=latest_version,
    )


def get_language_views(source, stix_id):
    """Build multilingual reading views for every language in which at
    least one translation of the object is offered.

    Args:
        source: A DataStore, DataSource, or any object providing
            ``all_versions(stix_id)`` and ``query(filters)``.
        stix_id (str): The id of the STIX object to read.

    Returns:
        dict: A mapping of language code to :class:`LanguageView`.
    """
    translations = source.query([
        Filter("type", "=", "language-content"),
        Filter("object_ref", "=", stix_id),
    ])

    languages = set()
    for lc in translations:
        languages.update(lc.get("contents", {}))

    return {
        language: get_language_view(source, stix_id, language)
        for language in sorted(languages)
    }
