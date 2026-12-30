# Broxy v0.3.0 product boundary

Start with **Supported Core** for local commands and proxy traffic. Enable the enterprise profile only when you have configured its policy and local services. These tiers describe operational scope. The [license](../LICENSE) applies across all four.

v0.3.0 is unreleased. The E8 and attachment requirements below describe the release target. Check the [changelog](../CHANGELOG.md) and your installed build before relying on them.

## Supported Core

The `broxy` binary (`broxy-cli`) covers local commands, Unix-socket IPC between the CLI and daemon, and configured HTTP proxy routes including streamed server-sent events (SSE).

| Workflow | Components and checks |
|---|---|
| Install and test | Follow the [quick start](../GUIDE.md#installation--quick-start). Run `broxy demo` on synthetic data and preview routing changes with `broxy install --dry-run`. |
| Scan and run commands | `broxy-scanner` detects sensitive values, `broxy-vault` holds session references, and `broxy-ast` checks command intent. Try `broxy scan` and `broxy run` on sample input. |
| Recover a result | Use `broxy-logzoom` to [query retained output](log-navigation.md). Check the [child outcome](command-recovery.md) before retrying. `broxy-ops` provides comparisons, validation, snapshots and rollback. |
| Route traffic and upgrade | `broxy-proxy` handles IPC, HTTP and SSE. After upgrading, restart explicitly managed proxies and run `broxy doctor` to compare capabilities. Old handles belong to the [issuing session](../GUIDE.md#automatic-git-worktree-sessions). |

## Opt-in Enterprise

The owner enables the RU 152-ФЗ policy under `[compliance.ru_152fz]` in [broxy.toml](../broxy.toml). Installing Core leaves the following integrations unconfigured.

- **Text.** Gate 1 (`broxy-ru-pii`) detects personal data. For a second opinion on free text, provision the frozen Gate 2 R4 model and `broxy-gate2d` separately. Armored Lock pins the owner's `gate2_socket`.
- **Business and clinical records.** `broxy-contour` supplies database and 1C policies. `broxy-medical` handles clinical records. Wire optimization (`broxy-wire-opt`) can shorten repeated references on the wire.
- **Cross-transport session risk (E8).** Details that are harmless in isolation can identify someone across turns. The v0.3.0 contract uses `session_risk.v1` and `AdmitTurn` to check the same session across the proxy and Contour RPC. Check capability support on both ends before relying on shared decisions.
- **Attachments.** Provision the local visual service, models and runtime separately. Use `visual-lab serve-visual` with `--ocr-profile strict` (default) or `--ocr-profile dense-form` for dense forms. This choice affects input recognition. Output verification still applies. Check `VisualReadiness` in `broxy doctor` before sending attachments. A readiness check cannot establish recognition quality.

One `VisualBudget` covers the **entire request**. It allows at most 16 attachments, 8 MiB of decoded input in total and 12 MiB of output in total. All attachments share one deadline measured on a monotonic clock. For example, two attachments of 5 MiB each exceed the input budget even if each fits on its own.

## Engineering / Lab

- `broxy-gate` runs [engineering checks](engineering/ironclad-broxy.md). `broxy-adversary` and [bench_v2](../tools/bench_v2/) evaluate behavior on test data.
- [Gate 2 training](../tools/gate2_lab/README.md), including [wave6_ml](../tools/gate2_lab/wave6_ml/RESULTS-WAVE6C-V2.md), produces candidates. A successful experiment does not replace R4.
- Other [visual-lab](../tools/visual-lab/) modes and [bitwarden-lab](../tools/bitwarden-lab/) are experimental. `broxy-exp` features are off by default.

## Archived

The [five standalone R5/R6 scripts](../tools/gate2_lab/archive/README.md) preserve historical procedures. They have no role in installation, upgrades or model selection. Shared helpers and active experiments remain in the [Gate 2 lab](../tools/gate2_lab/README.md).
