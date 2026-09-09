# Resurgam Ghidra extension

This extension adds a native dockable **Resurgam Results** provider to Ghidra's
CodeBrowser. It reads the bounded, digest-bound snapshot prepared beside a
project by `resurgam ghidra open` and never renders HTML.

The native **Ask** tab starts a process-bound, authenticated loopback helper
only for programs opened through `resurgam ghidra open`. The helper reads the
provider key from the OS keyring; the key is never passed to Ghidra. No model
provider is contacted until the analyst submits a question. Both the results
snapshot and assistant are bound to the active program's executable SHA-256,
selected analysis, and exact function identifier.

Optional one-time setup:

```text
resurgam ai configure --provider openai
resurgam ai status
```

Build the installable archive with:

```text
resurgam ghidra extension --ghidra-home /path/to/ghidra --output ./dist
```

Install the resulting ZIP from Ghidra's **File -> Install Extensions** dialog,
restart Ghidra, then enable **Resurgam Results Plugin** once under
**File -> Configure** in CodeBrowser. The provider subsequently appears under
the **Window** menu and opens automatically when enabled.
