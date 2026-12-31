# Browser-free SMS pilot
The native proof runs only on the Android phone containing the SMS inbox, with Termux:API installed and Android's SMS permission explicitly granted. The tablet may not contain the phone's SMS database. The Android permission prompt must be handled locally.

## Local synthetic test
From a checkout containing bridge_google_messages_native.py:

    python3 bridge_google_messages_native.py status
    python3 bridge_google_messages_native.py verify-local

The second command requires a local interactive terminal. It generates a random test marker, asks the user to receive an ordinary SMS containing that marker, and requires explicit confirmation before a single bounded inbox read. It outputs only a status. No message text, number, contacts, history or credentials are written to disk or to BRIDGE Docs.

## Resource characteristics
One short-lived API call, one latest SMS, 8-second read deadline, 64 KiB output cap. No browser, listener, background task, periodic polling, log, or message archive. No production watcher changes. Native Android SMS does not provide RCS access; the shared browser route remains a separate pilot with its own admission and session-safety gates.

## Deployment limits
Do not remotely grant Android permissions, automatically run verify-local, or enable real message export through this diagnostic. A separately reviewed authenticated message-response channel and per-request authorization are needed for cloud access. Unit tests use synthetic fixtures only; actual SMS permissions and phone compatibility still need a local test.
