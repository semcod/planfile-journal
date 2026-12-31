# Error Catalog

`planfile-journal` raises standard Python `ValueError` and `RuntimeError` exceptions mapped from `PyValueError` and `PyRuntimeError` in the Rust extension.

| Condition | Where emitted | Cause | Remediation |
| --- | --- | --- | --- |
| `Failed to append event line: ...` | `src/lib.rs` (`ValueError`) | Appending a JSONL event record failed (path, encoding, or I/O error). | Verify target journal path, permissions, and available disk space. |
| `Invalid event JSON: ...` | `src/lib.rs` (`ValueError`) | Input event payload cannot be parsed or serialized as JSON. | Validate JSON structure before calling PLOG/1 or append helpers. |
| `Event must be a dict` | `src/lib.rs` (`ValueError`) | Non-object JSON value supplied where an event mapping is required. | Pass a JSON object / Python `dict`. |
| Highwater scan failure | `src/lib.rs` (`RuntimeError`) | `scan_journal_highwater` could not memory-map or read the journal file. | Check file existence, readability, and journal integrity. |
