# Changelog

## v0.3.0

Workspace version `0.3.0` (git tag pending release sign-off). See the [product boundary](docs/PRODUCT-BOUNDARY.md) for the scope of each feature.

### Wave 1

- Local [command recovery](docs/command-recovery.md) can isolate malformed JSON in mixed transcripts when record boundaries are clear. Ambiguous fragments still stop recovery.
- Armored Lock preserves the owner's `gate2_socket` across project overrides. `broxy doctor` reports the upstream source from the merged policy.
- The AST guard recognizes more read-only developer commands, including Git config queries and bounded `sed` prints.
- LogZoom prioritizes assertion differences and build causes in the first response. `log facts` recognizes aligned fields and dotted metrics and flags conflicting values.
- RU PII Gate 1 recognizes more passport and document numbers with OCR errors near explicit field labels.

### Wave 2

- Gate 2 Track 6B distinguishes impersonal numbered clinical and statutory provisions from patient records. In the reported frozen R4 benchmark, false positives fell from **50 to 24 of 519** clean `public4` documents and **9 to 6 of 88** `public88` examples. These are live R4 regression measurements on fixed sets. Synthetic tests exercise the rules separately.
- [Agent controllers](tools/agent_controllers/README.md) choose log reads by question. [log_lookup.py](tools/log_lookup.py) bounds calls, total bytes and slice length.
- Feedback writers wait for in-progress disk flushes within a bounded lock window. The optional `invalid_utf8` breakdown distinguishes invalid sequences from incomplete input at EOF while preserving existing totals.
- Scanner entropy checks recognize qualified code and enum identifiers while retaining explicit credential checks.
- [Wave 6C-v2](tools/gate2_lab/wave6_ml/RESULTS-WAVE6C-V2.md) recorded the pre-fix R4 baseline and CPU candidate results. `guard-a` failed promotion and R4 remains in place. The 180-second Colab Stage 2 recipe is a proposed experiment.

### Wave 3

- Moved [five standalone R5/R6 scripts](tools/gate2_lab/archive/README.md) without changing their contents. Documented the four product tiers and retained shared lab dependencies.
- Visual service (`visual-lab serve-visual`) pins `--ocr-profile strict` (default) or `--ocr-profile dense-form` at startup while keeping `broxy.visual.v1` and output verification unchanged.
- Proxy attachment handling enforces a cumulative `VisualBudget` per request (at most 16 attachments, 8 MiB decoded input, 12 MiB output, one shared monotonic deadline) with bounded nonblocking Unix-socket connect and fail-closed HTTP 415 handling.
- E8 extends session risk checks across HTTP, MITM, scoped IPC (`session_risk.v1` / `AdmitTurn`) and Contour RPC through one shared session accumulator.
- The CLI reports `VisualReadiness` in `broxy doctor`, clarifies the Core vs Enterprise boundary in `broxy install --dry-run`, and aligns workspace crate versions to `0.3.0`.
