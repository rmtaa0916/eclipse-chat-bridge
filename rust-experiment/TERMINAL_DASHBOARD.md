# Native Rust private-test terminal dashboard

A lightweight static snapshot inspired by the existing Eclipse terminal bridge visual. Unlike the older animated interface it does not poll, spawn subprocesses, clear the screen, hide the cursor, change terminal settings, or require a renderer loop. Print only after a meaningful status change or explicit status request from the manager. Every visible word and value comes from fixed typed enums or aggregate counters, so request contents, IDs, paths, raw tool output, tokens, and credentials cannot be rendered accidentally. No new dependencies.

`render_stdout(&Dashboard)` returns a string using the current stdout terminal width once. The caller decides when to print or replace it. Redirected output, NO_COLOR (even an empty value), and TERM=dumb are plain text; ANSI color only supplements readable status words. `render(&dashboard, RenderOptions { columns, interactive, no_color })` is deterministic for tests. Width is bounded to 1–120 columns; long labels and large counters wrap rather than overflow. All visible text is ASCII for mobile terminal reliability.

```rust
use eclipse_bridge_rust_experiment::terminal_dashboard::{Dashboard,Lane,Status,LastEvent,NextAction,render_stdout};
let view=Dashboard{
    status:Status::Working,
    chatgpt:Lane::new(2,1,4,0,LastEvent::Started),
    gemini:Lane::new(0,0,2,1,LastEvent::NeedsAttention),
    next_action:NextAction::ReviewNeedsAttention,
};
print!("{}",render_stdout(&view));
```

Sample mobile presentation (illustrative counts only):

```
ECLIPSE BRIDGE
o---|============|---o
Native Rust / Private test
Status: Working
--------------------------------
ChatGPT | Working
Waiting 2 | Working 1
Done 4 | Review 0
[#########........] 4/7
Last: Work started
--------------------------------
Gemini | Needs attention
Waiting 0 | Working 0
Done 2 | Review 1
[###########......] 2/3
Last: Review needed
--------------------------------
Next
Review held work before
retrying.
```

`Dashboard.status` is the manager's verified overall state; the two provider lanes derive their own status from actual aggregate counters and event. A lane with zero total requests displays Waiting rather than falsely claiming all work completed. A result completed locally and a result delivered are different: use `LastEvent::Completed` for local work and `ReceiptConfirmed` for verified delivery, and choose completed counters consistently in the caller. This module never invents counts, auto-approves work, or displays an arbitrary error message. The private trial label deliberately distinguishes this from production.

Offline unit tests cover widths 1–150, ANSI stripping equivalence, redirection and NO_COLOR, ordinary status wording, absence of dim/invisible/cursor-control escapes, secret-free aggregate output, zero/extreme counts and deterministic no-animation rendering. No production Python UI, tablet, actual provider connection or live bridge was modified.
