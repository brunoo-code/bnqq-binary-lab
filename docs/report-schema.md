# Report schema

The JSON mode is intentionally small and stable for the first release.

| Field | Meaning |
| --- | --- |
| `file` | Input path supplied by the analyst |
| `format` | Detected container format, currently `PE` |
| `architecture` | `x86` or `x64`, derived from the optional-header magic |
| `entryRva` | Relative virtual address of the entry point |
| `imageBase` | Preferred image base from the optional header |
| `sections` | Section names, raw sizes and entropy values |

Entropy uses the Shannon formula over the raw bytes stored for each section. Empty or truncated sections produce a deterministic value and never cause a write to the input file.
