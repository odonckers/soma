# Soma Design System

Canonical brand, visual identity, and design system entry point for **Soma** — an open-source, self-hostable multi-agent operating system built in Rust for **Soma Desktop** (GPUI), **Soma TUI** (Ratatui), and upcoming **Native iOS** (`OOS-19`).

Detailed surface, layout, keyboard, and verification contracts live in [`docs/design/soma-clients.md`](docs/design/soma-clients.md). The structural product carry-over audit lives in [`docs/design/multica-carryover.md`](docs/design/multica-carryover.md).

---

## 1. Design Philosophy

Soma feels like a first-party native tool built for focused, long-running multi-agent work — never an Electron shell or web wrapper.

- **Apple-grade native craft:** Respect platform chrome (macOS traffic lights, unified `48 pt` toolbar, single adaptive `232 pt` sidebar with optional vibrancy), calm surface contrast, hairline `1 pt` dividers, and crisp typography. Legacy Highlands textures, dithered gradients, and retro borders are retired.
- **Calm density:** Show high-signal status, IDs, and workflow context without visual noise. Group updates, fold quiet activity rows, and reserve shadows strictly for floating layers.
- **Keyboard-first ergonomics:** Every primary workflow, jump (`⌘K` / `:`), toggle (`⌘B`, `⌥⌘B`, `v`), and triage loop works end to end without a pointer. Focus precedence is strictly **Modal > Editor > Pane > Workspace**.
- **Explicit safety over silent automation:** Moving keyboard focus never marks Inbox rows read; run completion never silently flips issue status; approvals never steal focus and always land on a neutral control.
- **Honest scope and provenance:** Surface hosting node (`soma@local` vs. federated peer), effective audience (`Private`, `Circle`, `Workspace`, `Peer-tainted`), and server-enforced errors directly where decisions happen.

---

## 2. Brand & Logo System

<img src="docs/design/assets/brand/soma-app-icon-1024.png" alt="Three green folds around a mint nucleus on deep pine" width="192" />

**Living Soma** takes its shape from a cell body. Three uneven folds draw the eye toward one nucleus, much as Soma brings together signals from agents, shared memory and other nodes. The asymmetry gives the mark a direction. In one color, the opening carries the nucleus through to the smallest sizes.

**Canopy** is the default for the brand mark and app icon. Green folds (`#40DA9D`) surround a luminous mint core (`#64FFE7`) on deep pine (`#063F38`). These are reference colors from the artwork. Keep the gradients in the SVGs and use the interface tokens below for controls and status.

### Choose the artwork

| Asset | Where to use it | Minimum |
| --- | --- | --- |
| [Primary mark](assets/brand/soma-mark.svg) | About panels, documentation and large headers on white or dark canvas | 32 px |
| [Monochrome template](assets/brand/soma-monochrome.svg) | Menu bar, tray, favicon and small badges. Apply the system tint or set `currentColor` inline. | 16 px |
| [App icon](assets/brand/soma-app-icon.svg) | Finder, Dock, Spotlight and iOS Home Screen. Supply the opaque, full-bleed square and let the OS apply its mask. | 16 px in lists, 32 px preferred |

Keep the square artboard intact. For standalone marks, leave another **one eighth of the SVG width** clear on each side, or 4 px around a 32 px asset. In system slots, use the platform’s own padding. Preserve the upright silhouette and open template center. Avoid stretching, outlining, extra glow and baked-in rounded corners. Use a contrasting template over busy surfaces or wherever the symbol communicates a required action.

[Compare the rendered sizes](docs/design/assets/brand/soma-logo-contact-sheet.png) or [inspect the full 1024 px icon](docs/design/assets/brand/soma-app-icon-1024.png). The 16 px color sample shows the limit of the detail. Prefer the template there.

### App icon choices

Start with **Canopy** on Desktop and iOS. Offer Midnight, Ember, Porcelain and Florid as the four alternate icons. [Compare all five palettes](docs/design/assets/brand/soma-a-colorways.png). A preference changes only the launcher icon. Keep the primary mark in Canopy and use the [same monochrome template](assets/brand/soma-monochrome.svg) for every menu bar.

| Palette | Full-bleed 1024 × 1024 source |
| --- | --- |
| Canopy (default) | [`assets/brand/variants/soma-app-icon-canopy.svg`](assets/brand/variants/soma-app-icon-canopy.svg) |
| Midnight | [`assets/brand/variants/soma-app-icon-midnight.svg`](assets/brand/variants/soma-app-icon-midnight.svg) |
| Ember | [`assets/brand/variants/soma-app-icon-ember.svg`](assets/brand/variants/soma-app-icon-ember.svg) |
| Porcelain | [`assets/brand/variants/soma-app-icon-porcelain.svg`](assets/brand/variants/soma-app-icon-porcelain.svg) |
| Florid | [`assets/brand/variants/soma-app-icon-florid.svg`](assets/brand/variants/soma-app-icon-florid.svg) |

Keep the Canopy source byte-identical to the default app icon. All five sources share the same geometry, transforms and named animation layers. Only the palette and accessible title vary.

### Living-cell motion

The app icon and primary mark share named layers inside `living-soma`. For future GPUI and SwiftUI in-app animation, keep `membrane` and `socket` steady. Let `fold-top`, `fold-left` and `fold-right` breathe together inside `folds`. Clip drifting folds to the membrane. Pulse `nucleus` about its local center (495, 515) in the 1000-unit square before applying the parent transform. Keep it inside the socket.

Use a single subtle breath when the view opens, then settle into the supplied static pose. Keep launcher icons, menu-bar templates and Reduce Motion presentations still. Always show run state separately in text.

---

## 3. Visual Language Summary

Authoritative token definitions and contrast tables live in [`docs/design/soma-clients.md` §§3–5](docs/design/soma-clients.md#3-soma-desktop-design-tokens-gpui-logical-points).

### Core Color Tokens (sRGB, Light / Dark Parity)

| Token | Light | Dark | Role |
| --- | --- | --- | --- |
| `canvas` | `#FFFFFF` | `#191B20` | Primary content area |
| `panel` | `#F5F6F8` | `#24272E` | Sidebar opaque fallback, toolbar, inspector chrome |
| `elevated` | `#FFFFFF` | `#2C303A` | Floating sheets, popovers, command palette |
| `selection` / `selection_inactive` | `#E0ECFF` / `#E8EBEF` | `#253E61` / `#313640` | Selected row/card fill (focused vs. unfocused pane) |
| `text` | `#191B20` | `#F5F6F8` | Primary readable text |
| `secondary` / `disabled` | `#525B68` | `#BAC2CD` | Metadata, timestamps, counts, unavailable labels |
| `border` / `border_strong` | `#D1D6DE` / `#6E7785` | `#3A404B` / `#8A93A2` | Hairline dividers / active control outlines |
| `accent` / `accent_text` | `#0056BC` / `#FFFFFF` | `#84BEFF` / `#111827` | Primary links, active indicators, checked controls |
| `focus_ring` | `#0056BC` | `#84BEFF` | `2 pt` focus ring offset `2 pt` outside control bounds |
| `success` / `warning` / `danger` / `info` | `#116B3C` / `#8A4F00` / `#B3261E` / `#0056BC` | `#63D095` / `#F2B857` / `#FF8980` / `#84BEFF` | Semantic status foregrounds (paired with matching `*_bg` tints) |

### WCAG 2.1 Contrast Floor

These measurements use the light (`#FFFFFF`) and dark (`#191B20`) canvases above. Check thresholds using unrounded sRGB relative luminance. The table rounds only for display.

| Foreground | Minimum | Light | Dark |
| --- | --- | --- | --- |
| Normal text | 4.5:1 | 17.23:1 | 15.93:1 |
| Secondary text | 4.5:1 | 6.87:1 | 9.59:1 |
| Focus ring | 3:1 | 6.87:1 | 8.85:1 |
| Essential outline (`border_strong`) | 3:1 | 4.53:1 | 5.56:1 |
| Menu template | 3:1 | 17.23:1 | 17.23:1 |

The template uses solid `#191B20` on white and white on dark. Canopy’s gradients vary in contrast. Use the template for essential symbols and reserve the lighter `border` token for decorative dividers. On vibrancy, selection fills or other backgrounds, check the final composite against the same thresholds.

### Typography, Spacing & Radii

| Dimension | Specification |
| --- | --- |
| `heading` | System UI Semibold (600), `17 / 22 pt` |
| `body` | System UI Regular (400), `13 / 18 pt` |
| `meta` | System UI Medium (500), `11 / 16 pt` |
| `mono` | System Mono Regular (400), `12 / 18 pt` (logs, IDs, diffs) |
| Spacing grid | `4 / 8 / 12 / 16 / 24 / 32 pt` (`16 pt` pane gutters, `12 pt` card padding) |
| Row & hit target | `32 pt` default row height (grows with dynamic text); `28 × 28 pt` minimum hit area |
| Radii & dividers | `6 pt` controls, `10 pt` sheets/popovers, `1 pt` hairline dividers |
| Floating shadow | `0, 4 pt` offset, `12 pt` blur, `16%` black — popovers, palettes, and sheets only |

### Vibrancy, Focus vs. Selection & Motion

- **Vibrancy:** Restricted solely to the Desktop sidebar navigation layer. Fall back to opaque `panel` (`#F5F6F8` / `#24272E`) when **Reduce Transparency** is enabled or vibrancy degrades contrast.
- **Selection vs. focus:** Independent channels. Desktop pairs tinted `selection` / `selection_inactive` fills with a `2 pt` offset `focus_ring` stroke. TUI pairs gutter `>` (focus) with col-1 `●` / `*` (selection), readable in monochrome.
- **Motion:** `100 ms` hover/press/toggle, `180 ms` pane/drawer/sheet transitions, and **`0 ms` for streaming log lines** (never animate individual log events). Under **Reduce Motion**, swap instantly without spatial travel.

---

## 4. Cross-Client Architecture

All Soma clients speak **Synapse** (`synapse`) to **Soma Node** (`somad`) for live orchestration and **Engram** (`engram`) for durable Markdown memory and Vaults/Docs, sharing one canonical navigation order:

`Inbox → Approvals → Chat → Docs / Vaults → Views → Pinned Projects → All Projects → Agents & Squads → Autopilot → Settings`

| Client | Stack | Connection Topology | Key Adaptation |
| --- | --- | --- | --- |
| **Soma Desktop** | Rust + GPUI (`apps/desktop`) | Always attaches to its **local Soma Node** (`ExternalService` or `DesktopManaged`); never connects directly to external nodes | Adaptive `232 pt` sidebar, `48 pt` unified toolbar, `360 pt` inspector (`⌥⌘B`), `3 / 2 / 1`-pane breakpoints (`1014 pt` / `653 pt`) |
| **Soma TUI** | Rust + Ratatui (`apps/tui`) | Same Synapse contract over local socket/node | Cell-grid breakpoints (`120×36` 3-pane, `80×24` stack, `60×16` compact, `<60×16` safe resize), `unicode-width`, `NO_COLOR` & ASCII fallbacks, `>`/`*` markers |
| **Native iOS** (`OOS-19`) | Upcoming native iOS app | **External Soma Node over Tailscale** (zero hosted relay, no bundled node) | Inherits audience labels, `(account, host, workspace, session, thread)` draft isolation, WCAG 2.1 contrast floors, neutral two-step approvals, `VisibilityRevoked` cache purge, and canonical nav destinations ([§8.4](docs/design/soma-clients.md#84-ios-phase-alignment-oos-19)) |

### Further Reading

- [`docs/design/soma-clients.md`](docs/design/soma-clients.md) — full token tables, surface contracts, keyboard map (`⌘K` / `:`, `⌘B` / `g`, `⌥⌘B` / `i`, `⌘/` / `?`), approval safety invariants, local-node lifecycle UX, and worked layouts.
- [`docs/design/multica-carryover.md`](docs/design/multica-carryover.md) — illustrated product structure and carry-over audit from Multica.
- [`docs/architecture/authorization.md`](docs/architecture/authorization.md) — Circles, Vaults, On-Behalf-Of (`actor ∩ delegator`), and federated peer grant model.
- [`docs/protocol/synapse.md`](docs/protocol/synapse.md) — Synapse open wire protocol specification.
