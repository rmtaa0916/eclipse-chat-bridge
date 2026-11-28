# BRIDGE control center

Run `BRIDGE` in native Termux or Debian to start/check the managed service and open the control center. Reopen an already running console after an interface update to load the new menu. A watcher restart is needed only when watcher code changes; use the managed service controls.

Choose a number and press Enter. The menus expose the live dashboard, service controls, queue and request status, saved results, request tools, storage and maintenance, logs and checks, and help/setup/advanced options. Use `0` to return, `K` to close the menu and keep the service running, or `Q` to request managed shutdown.

The native launcher source is `bin/BRIDGE-managed`. The Debian `bin/eclipse-bridge` entry delegates service ownership to that launcher when installed. Do not start an independent watcher beside the supervised service. Restart and shutdown defer when work is active or ownership cannot be verified; durable queue records and execution receipts remain in place.

The independent diagnostic lane supports `request_status` and `queue_status` during ordinary execution. It writes to a separate revision-protected status panel. It does not execute shell commands, interrupt work, alter FIFO order or replace ordinary receipts. Request lookup is restricted to its configured provider document. Saved-result tools recover overwritten ordinary receipts without replaying requests.

Storage checks retain the bounded log sink and storage watchdog. Maintenance must use minimal incremental backups, bounded output and free-space checks. Credentials, Android authentication settings, service privileges and execution approvals are outside menu publication.
