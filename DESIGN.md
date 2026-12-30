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

### Concept & Rationale

*Soma* means "body" — a unified whole bringing together autonomous agents, durable Markdown memory (**Engram**), and federated hosts (**Soma Nodes**).

The Soma mark consists of **two 180°-rotationally symmetric interlocking curved forms** surrounding a continuous, uniform-width **negative-space `S` channel**. The silhouette intentionally avoids generic AI sparkles, brains, and robot clichés. Built strictly from C1-tangent circular arcs and straight horizontal spans inside a `1024 × 1024` coordinate frame:

- Outer disc radius: `432 px` (`80 px` balanced margin on each side)
- S-channel gap width: `96 px` (`1.50 px` at `16 × 16` — stays cleanly open under antialiasing)
- Outer band thickness: `148 px` (nearly 1:1 optical match with the `140 px` inner rounded lobes)

All three variants share the exact same two vector paths so the negative-space `S` stays identical across every surface.

![Soma Brand Mark — Multi-Size Contact Sheet](docs/design/assets/brand/soma-logo-contact-sheet.png)

### Asset Inventory

| Asset | Path | Purpose |
| --- | --- | --- |
| Primary logomark | [`assets/brand/soma-mark.svg`](assets/brand/soma-mark.svg) | Dual-tone cobalt/indigo vector mark for light (`#FFFFFF`) and dark (`#191B20`) canvases |
| App icon | [`assets/brand/soma-app-icon.svg`](assets/brand/soma-app-icon.svg) | Full-bleed, opaque, unmasked `1024 × 1024` macOS/iOS app icon source (no baked-in squircle mask or outer shadow) |
| Monochrome template | [`assets/brand/soma-monochrome.svg`](assets/brand/soma-monochrome.svg) | Single-color, transparent, `currentColor`-tintable template for menu bars, trays, favicons, and monochrome UI |
| Contact sheet proof | [`docs/design/assets/brand/soma-logo-contact-sheet.png`](docs/design/assets/brand/soma-logo-contact-sheet.png) | `1×` multi-size verification (`16`–`512 px`) on light, dark, and monochrome grounds, `16`/`20 px` template tints, full-bleed source sizes, and a labeled macOS squircle mask preview |
| App icon proof | [`docs/design/assets/brand/soma-app-icon-1024.png`](docs/design/assets/brand/soma-app-icon-1024.png) | `1024 × 1024` full-bleed opaque raster render of `soma-app-icon.svg` |

<img src="docs/design/assets/brand/soma-app-icon-1024.png" alt="Soma 1024×1024 App Icon Preview" width="256" />

### Size & Variant Rules

| Context | Recommended Asset | Notes |
| --- | --- | --- |
| macOS Dock, Spotlight, iOS Home Screen (`32`–`1024 px`) | `soma-app-icon.svg` | Full-bleed, opaque, square source per Apple HIG; let macOS/iOS apply the system squircle mask and elevation |
| Marketing heroes, docs, README headers, in-app about (`≥ 32 px`) | `soma-mark.svg` | Contrast-verified on both `#FFFFFF` and `#191B20` (all gradient stops `≥ 3.08:1` unrounded) |
| macOS menu bar, system tray, favicons, monochrome badges (`16`–`24 px`) | `soma-monochrome.svg` | Transparent & tintable via `currentColor` (`#191B20`, `#FFFFFF`, `#0056BC`, `#84BEFF`, or OS template tint) |

### Clearspace & Minimum Sizes

- **Clearspace:** Maintain unobstructed padding around the `864 × 864` mark equal to at least **`1×` the mark's outer band thickness (`148 px` at `1024` scale, ~`17%` of mark width)**. Because `soma-mark.svg` and `soma-monochrome.svg` carry an **`80 px` built-in margin per side** inside the `1024 × 1024` viewBox, add at least **`68 px` extra clearance per side** (`148 − 80 = 68 px` at `1024` scale) beyond the SVG boundary so text or borders never crowd the S-channel exits.
- **Minimum sizes:**
  - `soma-monochrome.svg`: **`16 × 16 px`** (menu bar / favicon / tray).
  - `soma-mark.svg`: **`16 × 16 px`** minimum (legible in verified proof); **`24 × 24 px`** or larger preferred for dual-tone clarity.
  - `soma-app-icon.svg`: **`16 × 16 px`** Finder list / tab context; **`32 × 32 px`** or larger for Dock and Spotlight.

### Do / Don't

- **Do** use `soma-monochrome.svg` as a true template image (`currentColor` / OS tint) in macOS menu bars and dark/light status strips.
- **Do** keep both interlocking curves intact with uniform negative-space separation.
- **Do** preserve the `1:1` aspect ratio and keep `soma-app-icon.svg` full-bleed, opaque, and unmasked when importing into macOS/iOS asset catalogs (see the contact sheet for a labeled system-masked preview).
- **Don't** stretch, skew, outline, or rotate the mark arbitrarily.
- **Don't** recolor individual halves of `soma-monochrome.svg` or place `soma-mark.svg` on low-contrast mid-tone or busy photographic backgrounds without a calm backing surface.
- **Don't** add glow halos, retro dither effects, extra shapes, or AI sparkle motifs.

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

All opaque foreground/background pairs meet or exceed WCAG 2.1 AA floors (measured with unrounded sRGB relative luminance):

- **Normal text:** **`≥ 4.5:1`** (minimum across Soma's opaque token sets: `5.38:1` light, `5.56:1` dark; `text` hits `13.50:1` light / `10.01:1` dark).
- **Essential graphics, control borders, and focus rings:** **`≥ 3.0:1`** (minimum opaque: `3.55:1` light, `3.49:1` dark; every gradient stop in `soma-mark.svg` passes `≥ 3.08:1` against both `#FFFFFF` and `#191B20`).
- **Composited vibrancy layers** must also measure `≥ 4.5:1` for normal text and `≥ 3.0:1` for controls/focus rings.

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
