# Local marking materials for TLP / custom declaration integration tests

These JSON files are the local intelligence material used by
`../test_marking_definition_integration.py`. They are plain STIX 2.1 JSON and
are loaded from disk by the tests; no network or external fixture service is
involved.

## Identity contract under test

* The four standard TLP propagation rules are fixed Marking Definitions.
  Their rule content (`definition.tlp` color) is bound to one canonical
  identity (`id`, `name`, `created`) and that identity must be identical in
  every intelligence package that carries the rule:

  | color  | id                                                                 | name       | created                  |
  |--------|--------------------------------------------------------------------|------------|--------------------------|
  | white  | `marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9`         | `TLP:WHITE`  | `2017-01-20T00:00:00.000Z` |
  | green  | `marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da`         | `TLP:GREEN`  | `2017-01-20T00:00:00.000Z` |
  | amber  | `marking-definition--f88d31f6-486f-44da-b317-01333bde0b82`          | `TLP:AMBER`  | `2017-01-20T00:00:00.000Z` |
  | red    | `marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed`          | `TLP:RED`    | `2017-01-20T00:00:00.000Z` |

* An institution-defined sharing declaration is a `definition_type:
  "statement"` Marking Definition with its own UUID identity and free-form
  propagation text. It must keep that independent identity and content through
  serialization, re-parsing, bundle transport and reference resolution; it must
  never be validated as, or rewritten into, a standard TLP rule.

## Inventory

* `tlp/tlp-{white,green,amber,red}.json` - canonical standalone TLP
  Marking Definition materials.
* `packages/intel-package-alpha.json` - independent package A carrying all
  four canonical TLP definitions plus a TLP:WHITE-indicator and a
  TLP:AMBER-report.
* `packages/intel-package-beta.json` - independent package B carrying the same
  four canonical TLP identities plus a TLP:GREEN-indicator and a
  TLP:RED-note.
* `custom/acme-sharing-declaration.json` - standalone institutional sharing
  declaration (statement marking).
* `packages/custom-declaration-package.json` - package transporting the ACME
  declaration together with a report that references it, plus a canonical
  TLP:GREEN marking on a coexisting indicator.
* `tampered/*.json` - JSON-valid materials whose TLP content/identity binding
  is broken; parsing them must raise `TLPMarkingDefinitionError`. They exist to
  prove that producing parseable JSON is not sufficient for a marking rule to
  be valid.
