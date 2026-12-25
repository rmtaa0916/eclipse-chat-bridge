# Coldwatch source and dependency checkpoint (experimental, no live scope)

This branch introduces a fixed Rust guard, not a new production command or a new grant. The existing registered recipe engine, profile identities, queue generations, and live transport are unchanged.

## What is verified

`coldwatch_checkpoint_guard prepare` captures the actual complete spatial source and installed dependency bytes separately, including the package lock SHA-256, reviewed guard artifact SHA-256, and active reviewed runtime profile digest. The declared Git commit is a label supplied by the owner; it is not independently verified by the guard. Validate actual HEAD and clean source using the existing reviewed Git inspection before preparing a checkpoint. Capturing installed bytes does not independently prove their provenance from the package registry.

The workspace must be an existing independently owner-reviewed staging directory, not the normal Coldwatch checkout. Build outputs are bounded, excluded from the immutable input manifest, and checked for symlink/escape conditions. Only literal npm `.bin` symlinks with in-tree file targets are recorded; arbitrary linked workspaces, hardlinked inputs, escaped links, non-owner or group-writable paths, and excessive trees are refused. No dependencies are installed or fetched.

The fixed task selectors are:

- `unit-tests`: reviewed Node executable with literal `--test tests/unit.test.mjs tests/deployment-shell.test.mjs` (30 s).
- `model-tests`: reviewed Node executable with literal `--test tests/sculta-door-dock.test.mjs` (45 s).
- `vite-bundle`: reviewed Node executable with literal `node_modules/vite/bin/vite.js build` (55 s). This is a staging bundle build only, not final package/deployment.

`package-build.mjs` writes the canonical Apps Script page and consumes generated bundle inputs. It is not covered by this capability. A future separate receipt-bound generated-output checkpoint is required before enabling packaging or deployment.

The module verifies all enumerated input bytes before and after a cooperating caller's execution, holding a private advisory lock. The exact fixed `ToolRequest` output is **not** an approval or execution permit. A Linux synthetic fixture locally reviews the already installed Node executable and executes the fixed test request through the existing ProfileRunner; this is not a real Coldwatch build or Android production proof.

PRoot is not a filesystem sandbox. Native Android and PRoot previously refused or failed security assumptions involving raw openat2 / symlink-root boundaries and sealed execution. This guard independently compares canonical paths, metadata, exact bytes, and literal .bin link targets, but cannot mathematically eliminate races from another same-owner process that ignores its lock or give OS isolation to trusted Node/Vite code. Do not run untrusted uploaded scripts, arbitrary argv, or concurrent project writes. Device compatibility and resource cost must be measured on the actual tablet before any live tool enrollment.

## Existing profile preflight

```
coldwatch_checkpoint_guard preflight ROUTES PROFILE_PARENT
```

The active ChatGPT runtime profile is opened without modifying it. Its Node executable must independently verify against an existing reviewed alias. Historical staged Node availability is not proof of active production enrollment. If Node is not already reviewed, the command refuses preparation and reports the need for separate owner-reviewed profile evolution.

```
coldwatch_checkpoint_guard prepare ROUTES PROFILE_PARENT STAGING_WORKSPACE DECLARED_SOURCE_COMMIT REVIEWED_GUARD_ARTIFACT ARTIFACT_SHA256 PRIVATE_MANIFEST PRIVATE_LOCK unit-tests model-tests vite-bundle
coldwatch_checkpoint_guard verify ROUTES PROFILE_PARENT PRIVATE_MANIFEST MANIFEST_SHA256 PRIVATE_LOCK unit-tests REQUEST_ID
```

A private owner-reviewed artifact must be installed in an owner-only executable path (0700), with exact hash independently pinned by the existing release process. Checkpoint preparation does not confer consent.

## Owner-enrolled profile generations and future registered execution

Do not replace `rust-runtime-chatgpt` or mutate its immutable `profile.json`. RuntimeProfile digest includes executable tool identities, aliases and search paths; changing it would invalidate existing exact recipe, root and historical runner bindings. Preserve old profile directories and journals for receipt verification.

A future dedicated typed checkpoint recipe, explicitly reviewed by the owner, must bind the exact trusted compiled guard artifact/source-version digest, checkpoint manifest SHA, physical staging root, task enum, installed dependencies and reviewed runtime profile digest. The existing ProfileRunner must pin the exact Node executable and invoke only the fixed literal request while holding the verified checkpoint lock through post-verification. No raw scripts or mutable arbitrary source are allowed. Use the existing global one-use gate, durable receipts and no-replay recovery. A checkpoint mismatch must deny before any execution; post-verification failure is not a successful checkpoint result.

If the desired Node alias is absent, create a separate versioned runtime profile directory under the existing owner-private profile parent using the current owner-review APIs. It is a distinct immutable profile digest, not a new service. Introduce an exact provider/digest-to-runner generation selector: old proofs and receipts use the retained old runner; new checkpoint grants target only the new approved profile/directory and separately reviewed staging root. Obtain exact owner review of the new profile alias/tool hash and root-policy additions; no automatic transfer of old grants or changes to old receipt journals. Versioned queue/registry/transport rebind must be verified before this is exposed remotely.

The current Coldwatch metadata generation deliberately allows exactly three read-only Git recipes. This checkpoint experiment does not change that scope, and does not claim complete production build/test capability.
