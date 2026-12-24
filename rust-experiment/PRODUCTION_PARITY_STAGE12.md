# Stage 12: managed native Rust private-test runtime

This is the bounded, independently authorized private-test runtime, not a replacement of the existing live Python service. Telegram is out of initial scope. The exact Stage11 source was exercised on the tablet using two normal-ID real native requests and separate receipt recovery. Stage12 adds:

- Registry for exact locally reviewed ordinary-ID background requests, independent of the remote document; immutable grants, optional reviewed tool profiles, irreversible partial-provision hold and exact per-dispatcher binding. Both providers support the existing bounded reads/list/results/find/context and explicitly reviewed bounded scripts within the isolated workspace. Foreground, authentication and unknown requests are not admitted.
- One canonical global admission gate and a singleton managed scheduler. Two simultaneous provider lanes when measured resources allow, one mutable delivery lane per provider, fair selection, maximum one script by default, no replay after interruption; stop/drain joins all started workers. Current native bounded script limit is 60 seconds in this managed mode.
- Private rolling receipt journals preserve exact independently proven prior receipt before replacing the latest field, never delete history or overwrite unknown previous displays. Revision metadata and bounded retry policies reduce repeated full reads. Real staged OAuth remains cached and serialized across provider sessions; test transport uses thread-safe native backend without unsafe Send.
- A plain-language terminal dashboard uses aggregate provider lanes, status labels and progress bars, without a background animation loop; optional existing Android toast and replaceable system notification helpers run off the execution path, with bounded shutdown. Android-visible delivery is not yet verified.
- Managed native composition separates exact terminal execution from rolling delivery. Prior unresolved receipt delivery blocks new provider work. Already-confirmed terminal receipts are skipped using exact local digest verification; no automatic remote grant. A fixed four-request private trial launcher is available for an operator-authorized staged test. It supports cooperative stop/drain, bounded cycles and local status verification.

## Verification

Full pinned offline suite: **349 passed, zero failed**. The final managed trial launcher compiled after removing a warning and printed all four fixed fixtures. A fresh synthetic setup provisioned four exact local/global approvals without network and zero dispatch permits, then verified local status 0/4. Actual managed continuous Docs and Android notification visibility have not yet been tested on the tablet.

## Release boundary

The included native test scope explicitly **denies the live document IDs**. Tests and a fixed private trial launcher do not establish an always-on production receiver. See `CUTOVER_AUDIT.md` for the remaining installed-source, route, history, receipt, service and rollback gates, and the three component reports for exact scope. No tablet dependency installation, production token, old queue or live service change was performed in this cloud development stage. Do not run the fixed trial against existing live Docs or stop the Python watcher.
