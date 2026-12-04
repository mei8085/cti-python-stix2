# Local email materials for STIX 2.1 email integration tests

These deterministic RFC 5322/MIME materials back
`../test_email_forensics_integration.py`. They are test data only; the
expectations in the test are derived from the STIX 2.1 specification
(section 6.6, Email Message Object / Email MIME Component Type) and from
`manifest.json`, not from the library's validation implementation.

## Files

- `case-784-multipart.eml` — a forensic handoff email with structure

  ```text
  multipart/mixed
  ├── multipart/alternative
  │   ├── text/plain   (inline body rendering, base64 transfer)
  │   └── text/html    (inline body rendering, references the PNG cid)
  ├── text/plain       case-784-note.txt      (attachment role)
  ├── application/pdf  case-784-invoice.pdf   (attachment evidence)
  └── image/png        case-784-signature.png (inline evidence, Content-ID)
  ```

  It includes From/Sender/To/Cc headers, two ordered `Received` lines, a
  fixed `Date`/`Message-ID`, repeated-style custom headers and an
  RFC 2047 encoded-word header (`X-Forensic-Label`) that must be decoded
  before STIX inclusion.

- `case-784-plain.eml` — a single-part `text/plain` message. It must map to
  `email-message` with `is_multipart=false`, a message-level `body` and no
  `body_multipart`.

- `originals/` — the exact payload bytes used to build every MIME part
  (the independent content sources). The PDF and PNG are valid deterministic
  binary fixtures.

- `manifest.json` — per-email expected headers, ordered part roles
  (`body` / `attachment` / `inline`), exact `Content-Type` and
  `Content-Disposition` header values, SHA-256 of every decoded part payload
  and of each raw `.eml`, and the expected STIX mapping
  (`body` string vs `body_raw_ref` Artifact).

All bytes are deterministic (fixed MIME boundaries and timestamps), so the
tests are reproducible without network access or external mail servers.
