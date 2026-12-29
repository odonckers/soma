# oxi and pulse

Phase 3 design and interaction contract for **soma**. Use the section links in implementation issues. A feature is complete when a person can reach the same outcome with the keyboard in both clients, recover from an interruption and tell which host will act.

## Ownership

**oxi** is the Rust GPUI desktop client. **pulse** is the Rust Ratatui terminal client. Both render authorized **synapse** data through the SDKs. **somad** owns live orchestration, workflow transitions, sessions, runs and decisions. **engram** owns durable Markdown documents, memory and recall. Open a linked workspace document through engram with a path back to the issue. Never turn log text into a decision or a memory write.

The following are product requirements, not claims about existing API support. Require stable scoped IDs, visible capabilities, ordered workflow definitions, revisions, event cursors and mutation receipts or an equivalent reconciliation mechanism. Track gaps in the protocol before enabling dependent controls. Local state owns drafts, presentation and selection only. A hidden or disabled control never replaces server authorization.

## Design precedents

| Reference | Decision for soma |
| --- | --- |
| [Apple sidebars](https://developer.apple.com/design/human-interface-guidelines/sidebars) | Keep navigation shallow, collapsible and subordinate to the working pane. |
| [Linear boards](https://linear.app/docs/board-layout) | Change the projection of a query while keeping the same selected issue and commands. |
| [Zed key contexts](https://zed.dev/docs/key-bindings) | Dispatch a named action through the focused view so editing and browsing can share keys safely. |
| [Things Quick Find](https://culturedcode.com/things/support/articles/2803584/) | Search and jump without navigating the hierarchy. |
| [Arc spaces and pins](https://resources.arc.net/hc/en-us/articles/44412972248471-Arc-Sunset-Key-Dates-and-What-to-Expect) | Keep pins scoped to their workspace. Switching hosts must remain explicit. |
| [Multica issues](https://multica.ai/docs/issues) and [inbox](https://multica.ai/docs/inbox) | Keep the issue as the durable conversation, group notifications and make assignment consequences visible. |
