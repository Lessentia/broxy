# Broxy backlog

## v0.3.0 delivery status

See the [changelog](../CHANGELOG.md) for results and the [product boundary](PRODUCT-BOUNDARY.md) for deployment scope.

| Wave | Status | Scope |
|---|---|---|
| 1 | Delivered | Mixed-JSON recovery, Armored Lock and upstream diagnostics, AST false-block fixes, LogZoom first responses and field lookup, Gate 1 document OCR. |
| 2 | Delivered | Track 6B clinical provisions, query-directed controllers and bounded lookups, feedback locking and UTF-8 diagnostics, qualified code identifiers, [Wave 6C-v2 evidence and recipe](../tools/gate2_lab/wave6_ml/RESULTS-WAVE6C-V2.md). |
| 3 | Delivered in documentation and lab tooling | Four product tiers, [five archived R5/R6 scripts](../tools/gate2_lab/archive/README.md) and updated agent instructions. |
| 3 | Verify on the combined build | Dense-form OCR service mode, cumulative visual limits, E8 admission across proxy and Contour RPC, visual readiness in `doctor` and the Core install boundary. |

The 180-second Colab Stage 2 experiment remains open. The CPU candidate failed promotion. Keep frozen R4 as the baseline.

## Future idea · Adaptive Typo & Voice-Phonetic Normalization Dictionary (Opt-In)

**Motivation:**
Users interacting via voice dictation or fast typing frequently produce phonetic transcriptions or recurring typos of technical acronyms and domain terms (for example, typing Cyrillic `"пэдээф"` instead of `"PDF"`, or dictated phonetic spellings of `"LLM"`, `"JSON"`, `"SSH"`, `"SQL"`). Normalizing these locally before sending to the LLM both reduces token consumption (6 Cyrillic letters -> 3 ASCII letters) and improves semantic clarity.

**Design Constraints (Non-Negotiable):**
- **Interactive consent before rewriting:** Never silently alter user text on guessed typos without prior approval. Candidate mappings should be proposed to the user (e.g., `broxy dict suggest` / interactive confirmation prompt) and only active once explicitly accepted into the user's local dictionary in `broxy.toml`.
- **Zero meaning distortion:** Must never rewrite code blocks, quoted literals, file paths, or domain-specific identifiers where the original spelling is intentional.
- **Privacy alignment:** All dictionary matching and normalization runs 100% locally in RAM before outbound redaction, reducing user stylistic fingerprinting (characteristic typos) as a side benefit without dropping any meaningful information.
- **Target placement:** Experimental module (`exp-normalizer`, default OFF, Cargo feature gated) once core stability and user workflow UX are validated.
