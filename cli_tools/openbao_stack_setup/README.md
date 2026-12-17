# OpenBao Stack Setup

`stack-setup` is the trusted-workstation CLI for OpenBao custody, bootstrap, credential/access preparation, recovery verification, and explicit delivery operations. It is separate from the Tooling container and shared SDK release.

## Select the target

Use the reviewed `stack-setup-vX.Y.Z` source with its committed lock and published SDK dependency. For help, run `uv run --frozen stack-setup --help` in `cli_tools/openbao_stack_setup/`.

Run the following commands from the **selected client Git checkout**. Set `SETUP_PROJECT` to the absolute path of `cli_tools/openbao_stack_setup/` in the pinned Tooling checkout. Set `CONTEXT` and `CLIENT` to the approved Kubernetes context and client identity.

```bash
uv run --project "$SETUP_PROJECT" --frozen stack-setup preflight \
  --context "$CONTEXT" --client "$CLIENT"
```

[Source verification](src/openbao_stack_setup/selection.py) finds the client checkout from the working directory, reads the cluster directory from the staged selection, and acquires the pinned Base and add-on sources in a temporary directory. If the selection or prerequisites do not match, correct them before proceeding.

## Bootstrap or reconcile

Use `bootstrap` for a new installation or to resume a matching interrupted bootstrap. Stop for recovery review if the target and custody checkpoint disagree. After bootstrap is complete, use `reconcile`. Set `FIRST_PACKAGE` and `SECOND_PACKAGE` to the protected paths of two distinct custodian packages from the matching recovery set:

```bash
uv run --project "$SETUP_PROJECT" --frozen stack-setup reconcile \
  --context "$CONTEXT" --client "$CLIENT" \
  --custodian-package "$FIRST_PACKAGE" --custodian-package "$SECOND_PACKAGE"
```

If using a custom custody location, pass `--custody-root` with the same directory used at bootstrap. Confirm the target when prompted. Never pass credential values as arguments. Save and acknowledge newly generated passwords at the controlling terminal.

Both commands prepare selected credentials and access. Missing enabled inputs are prompted automatically; use `--input-group ADDON/GROUP` to update an active group. After an interruption, check which writes succeeded and verify the selection before retrying. Pending password delivery is bound to the verified selection. Check Secret delivery and application readiness separately. See the [command parser](src/openbao_stack_setup/main.py) for supported operations.

## Docling

Docling selection comes from `monitor-agentgateway-extproc/client-values`: `docling.enabled` and `docling.mode: internal|external`. Reconciliation creates a missing `docling/internal.apiKey`, preserves an existing key, and mirrors it to `monitor-agentgateway-extproc/internal.doclingApiKey` for approved External Secrets delivery. Internal mode delivers the key to `docling/docling-api` and `monitor-agentgateway-extproc/monitor-agentgateway-extproc-docling-secret`, both in field `api-key`.

External mode needs the extProc delivery and secure operator staging of the same key as `DOCLING_SERVE_API_KEY` on the Serve host; it does not require a local Docling workload Secret. Serve uses native `X-Api-Key` authentication. The retired `secret set docling-inference` command is unavailable; existing bearer-token records are preserved and unused.

The authoritative procedures are shared [OpenBao operations](https://github.com/neurwerk/docs_dev/blob/main/operations/openbao.md) and [recovery custody](https://github.com/neurwerk/docs_dev/blob/main/operations/recovery-custody.md). See [release adoption](../../docs/releases.md) for the separate SDK/setup publication boundary and the selected release's exact prerequisites. Unsupported older add-on definitions and historical add-on record migrations have no fallback.
