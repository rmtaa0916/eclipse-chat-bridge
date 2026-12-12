# H11 staging coverage diagnostic

Q111 rejected an unexpected file. Q112 reported one protected-name source
in each staging directory. The strict collector remains unchanged in its
authorization and full-evidence behavior. The separate partial diagnostic
never opens protected-name source files, exposes no protected filenames or
hashes, reports excluded counts, and uses a distinct non-preflight schema.
An equal count does not establish equality of excluded files. A full remote
project readback and authorized operation are not supplied by this change.
