# SecureFlow AI: interface audit and proposed direction

Date: 1 December 2026
Scope: `frontend/` only. No backend, API, auth, routing or database change.
Method: every route rendered against the running API at 1440 x 900 in dark, the twelve busiest
rendered again in light, and the shell rendered at 390 x 844; DOM measurements for pill counts,
type sizes, radii and navigation geometry; source read for each finding below.

---

## 1. Verdict

The product underneath is good and the copy is unusually honest. The interface does not look
like the product it describes. It looks like a 2024 AI dashboard template: navy-blue surfaces,
a particle field behind the content, a greeting headline, module numbers as eyebrows, and
colour sprayed across every badge.

Two separate problems, with different causes:

- **The chrome is decorated.** Particle canvas, card sheen, glowing tab pill, gradient scroll
  bar, drifting blobs, gradient logo tile, 35 to 59 coloured pills per screen. This directly
  contradicts `docs/SECUREFLOW_DESIGN_SYSTEM.md`, which opens with "No gradients, glow effects
  or decorative animation". The UI drifted away from its own documented system.
- **The public surfaces are a different product.** The landing page is a purple-to-blue WebGL
  wash, an orbit ring, gradient text on every heading, and glowing pill buttons. None of the
  console's restraint, none of its honesty.

So this is not "light slop, polish only". The console is moderate slop with a strong content
core; the landing and login pages are heavy slop. Both get the full pass, but the console keeps
its sections, order and components while the paint and the primitives change.

---

## 2. What the interface is doing well (keep it)

- **Copy.** Specific and checkable: "A connector is never called healthy because a variable
  exists", "Nothing is invented on the privacy page", "Simulation outcomes are synthetic".
  This is the strongest part of the product and the redesign must not dilute it.
- **Information model.** Queue, detail, evidence, timeline, ownership, linked detections. The
  incident record is genuinely well built.
- **Empty and error states** exist everywhere, name the failure, and offer a retry. Most
  dashboards do not have these at all.
- **Application components.** `ui.tsx`, `design.tsx`, `charts.tsx` are the right layer. Charts
  are hand-built SVG over real API series, which is exactly what the repo rules ask for.
- **Accessibility plumbing.** Focus trap, skip link, `aria-current`, labelled icon buttons,
  reduced-motion handling, axe in CI across 18 routes in both themes.

The redesign reuses all of this. It restyles the layer, it does not rebuild the product.

---

## 3. Findings

Each line is sign -> where it lives -> what replaces it. Line numbers are from the current tree.

### 3.1 Surfaces and colour

| Sign | Where | Replacement |
| --- | --- | --- |
| Navy-blue ramp (`#0A0E15`, `#0E141F`, `#131B2A`) with a blue cast | `styles.css:11-25`, `secureflowTheme.ts:30-40` | One graphite ramp with a faint green-grey cast, so surfaces read as instrument panel, not "cyber blue" |
| Two competing accents: Astryx blue `#4D9DFF` for primitives, mint `#3FCE8E` for app buttons | `secureflowTheme.ts:22` vs `styles.css:20` | One accent. Chrome is ink and bone; colour is reserved for severity and the live stream |
| Radial colour washes behind content | `styles.css:471-484` (`.fluid-layer::before/after`), `landing.css:142` | Removed |
| Animated particle canvas over every page | `CyberFluidBackground.tsx` (86 particles, 4 hues, pointer force), mounted at `layout.tsx:336` | Removed. It is the single loudest tell and it puts colour behind form fields |
| WebGL fluid shader behind the hero | `PublicShader.tsx` (full fragment shader, rAF loop, cyan + violet) | Removed |
| Rotating orbit rings behind the headline | `landing.css:163-198` | Removed |
| Pointer sheen following the cursor across every card | `styles.css:324-341` + `layout.tsx:150-180` | Removed. Hover is a surface step and a hairline |
| Gradient text in headings | `landing.css:243` (`.lp-gradient`), used 4x in `Public.tsx` | Solid primary text |
| Glows: logo tile, primary buttons, tab pill, nav rail, scroll bar | `landing.css:54, 282, 297`; `styles.css:459-465, 485-496, 688-693` | Removed. Depth comes from surface steps and hairlines |
| Purple "test domain" badge and five other hue families as decoration | `ui.tsx:20-33` (`Tone` union has 9 entries) | Severity keeps 5 tones. Origin, role and count become quiet text |

### 3.2 Type

| Sign | Where | Replacement |
| --- | --- | --- |
| `MODULE 02` uppercase tracked eyebrow above every page title | `layout.tsx:356-383`, `styles.css:290` | Removed. The page title names the page |
| Greeting headline `Good to see you, Priya` | `Overview.tsx:53` | `Security overview`, with the period of the data beneath |
| Table headers 10.5px uppercase with 0.09em tracking | `styles.css:634-638` | 11px sentence case, secondary colour, one weight |
| Seven arbitrary weights: 550, 600, 620, 650, 660, 680, 800 | `styles.css` (11 hits) | 400 and 500, with 600 only for the primary button label |
| Landing at 700, 800, 850, 900 | `landing.css` | 500 |
| Negative tracking on small text (`-0.005em` card titles, `-0.02em` page title) | `styles.css:347, 288` | Zero on anything below 18px |
| Chart labels at 8, 9 and 9.5px | `charts.tsx:54, 95, 128, 131, 164, 230` | 11px mono, one size for axes, one for values |
| Title Case mixed with sentence case (`Critical Assets`, `High Assets`) | `Assets.tsx:53-56` | Sentence case everywhere |
| Identifiers, IPs, timestamps and refs in the sans face | tables across 12 pages | Mono, tabular, one size, right-aligned where numeric |

### 3.3 Colour as status language

| Sign | Where | Replacement |
| --- | --- | --- |
| 35 pills on Overview, 46 on Detections, 54 on Monitoring, 59 on Assets (measured) | `ui.tsx:20-52` badge family | A 3px severity tick at the row start plus the severity word. Pills survive only for the six lifecycle states that need a strong signal |
| Every row in Vulnerabilities carries a red `critical` pill, so the wall of red says nothing | `Vulnerabilities.tsx` table | Tick + word. Colour regains meaning because it is scarce |
| `demo` badge repeated on every seeded row | `ui.tsx:47-52`, all list pages | One workspace-level marker in the top bar (already exists), plus a mono `demo` suffix on the reference only where the record is synthetic |
| Risk score as a filled pill (`100` red, `0` blue) | `ui.tsx:41-46` | Mono number, right-aligned, coloured text only above 70 |
| Status as a pill in every table | `ui.tsx:35-39` | Status word in mono with a 5px dot. Pills only in detail headers |

### 3.4 Layout and density

| Sign | Where | Replacement |
| --- | --- | --- |
| Four equal stat cards on eight pages, each with a decorative icon | `design.tsx:10-27`, used in Overview, Incidents, Detections, Assets, Intel, Reports, TriShield, DataProtection | One figure per screen gets size. The rest become a compact stat strip: label above, number in mono, comparison beside |
| Rows grow to 72px because a second line and a badge are added under the title | Incidents, Detections, Vulnerabilities, Assets | One 44px row: reference, title, severity tick, status, owner, age. Detail lives in the drawer |
| Overview stacks six cards, four charts, a gauge and a sparkline at equal weight | `Overview.tsx` | One main chart (event volume with the high-severity band), one queue, one asset list, three compact figures |
| Network shows three equal charts side by side | `Network.tsx` | One main chart plus two ranked lists |
| Six identical scenario cards, each with its own filled green button | `Simulations.tsx` | A list of scenarios with one action per row; the accent appears once |
| Last navigation item is clipped: `/demo-data` sits at y 882-914 in a 900px viewport, and the nav container is `overflow: hidden` | measured in the running app | Nav scrolls, footer reserves its height, and the item is reachable at 900px and at 768px |
| Mobile KPI footer wraps to five lines because the spark reserves 96px while being hidden | `styles.css:585-586`, `@media (max-width: 900px)` | Spark removed; the foot gets the full width |
| Grid gaps of 14px next to 22/24/56px page padding | `styles.css:355`, `.page` | 4px grid: 16px gaps, 24/32px page padding |

### 3.5 Motion

| Sign | Where | Replacement |
| --- | --- | --- |
| Every section hidden at opacity 0 until scrolled into view, 460ms with translate and scale | `motion.tsx:8-60` (`ScrollReveal`), `styles.css:359-372` | Removed for app pages. One 160ms fade on route change |
| Per-section stagger up to 320ms on every navigation | `styles.css:520-532` | Removed |
| Infinite pulse on the last point of every chart series | `charts.tsx:77-88`, `styles.css:562-566` | Static end marker |
| 34s and 46s drifting background blobs, 34s orbit rotation, 1.9s pulsing hero dot | `styles.css:554`, `landing.css:197, 231` | Removed |
| Card hover lifts 2px and lights a blue sheen | `styles.css:550-556` | Hover: `background` and `border-color`, 120ms |
| Tab panel enters with a 4px blur | `styles.css:700-704` | 120ms opacity, nothing else |
| Shimmer skeleton loop | `styles.css:670-671` | Static skeleton, no animation |

### 3.6 Copy and claims

| Sign | Where | Replacement |
| --- | --- | --- |
| Truncated placeholders: `Search reference, title or`, `Search name, host, IP or t`, `Search title, IP, user or typ` | Incidents, Assets, Monitoring, Websites | `Search` plus the field scope in the hint, or a wider field |
| `MODULE 01` on the login screen | `Public.tsx` login panel | Removed |
| Landing stat band claims `41 database tables`; the schema has 53 | `Public.tsx:77-82` | Remove the band, or replace with facts that are checkable from the product |
| Landing claims `5 simulation scenarios`; six exist | `Public.tsx:80` | Same |
| `Fifteen connected modules` while the sidebar has 20 destinations and numbering runs to 17 | `Public.tsx` section copy | Say what the console does, not how many parts it has |
| Three entry points to the same place: nav item, top-bar `Simulation lab` button, Overview `Run a simulation` | `layout.tsx:57, 236-243`, `Overview.tsx:55` | One: the nav item. The page keeps its own action |
| `Sparkles` icon on `Generate report` | `Overview.tsx:57` | `FileText`, or no icon |
| `⬡` and `●` used as icons in the landing preview | `Public.tsx:227, 229` | Line icons from lucide, or plain text |

---

## 4. Direction

Five lines, derived from what the product does, not from what is trending.

- **Product.** The working console for a small security team: ingest telemetry from identity,
  endpoint, email and network sources, score detections with stored factors, and move each
  incident from open to contained with the evidence attached.
- **Character.** Exact, watchful, unhurried. A tool that is looked at for eight hours and never
  raises its voice.
- **World.** The night shift of a security operations room: instrument panels, chart recorders
  on gridded paper, stamped case files, a desk lamp, indicator lamps that light only when
  something is real. Surfaces are graphite with a faint green-grey cast, the way old instrument
  glass looks under a lamp. Paper is the second material, for evidence and timelines.
- **Moments.** Two, and only two. (1) The overview chart as a chart recorder: gridded paper, the
  volume trace in muted ink, the high-severity band in one severity hue, mono axis labels, a
  `now` marker at the right edge. (2) The incident record: a case header with a mono reference
  and a severity tick, above a stamped timeline.
- **Signature.** The severity tick: a 3px vertical rule at the start of every row and every
  record, in the severity colour, with the severity word set in quiet mono beside it. Everything
  else in the row stays neutral, so one glance down a table finds the critical rows.

### What that means for colour

The chrome goes monochrome. Primary action is bone on dark and ink on light, not a coloured
button. Colour appears in exactly three places: the severity tick and word, the live-stream dot,
and inside a chart where a hue means a series. That is how a real SOC console earns its
authority: the operator's eye is trained to catch the one red row, and that only works when red
is scarce.

Proposed tokens (exact values, dark first, light second):

```
base        #0F1210  / #F3F2ED     panel      #191D1A  / #FFFFFF
canvas      #141715  / #FAF9F5     raised     #1F2420  / #F7F6F1
line        #2A302B  / #DCDAD1     line-strong #3A423C / #C6C4BA
ink         #E6E8E1  / #141714     muted      #A2A8A0  / #565C56
faint       #767D76  / #7B817A     accent     #E6E8E1  / #1A1D19  (on-accent inverted)
live        #6FA98A  / #2F6B4F
critical    #DC6A5C  / #A8382E     high       #D2903F  / #8F5A12
medium      #B9A24E  / #75610F     low        #7C9FB8  / #3D6480
info        #8E958F  / #5F6862
```

Contrast targets: body text at least 7:1, secondary 4.5:1, the severity words 4.5:1 on their
surface, and the focus ring at least 3:1 against both the surface and the control.

### Type

System UI sans for the interface at 400 and 500, which keeps the app free of a webfont download
and a third-party request. Mono for everything the operator compares: references, timestamps,
IPs, hashes, counts, risk scores. Sizes: 11 meta, 12 supporting, 13 body and table, 15 card
title, 20 page title, 26 the one figure that leads the screen. No uppercase tracking anywhere.

### Shape

Controls 6, cards 8, panels and dialogs 10, no pills except the five lifecycle states that
deserve one. Nested radii subtract the padding. No shadows in the app; hairlines and surface
steps only.

---

## 5. The nine passes, mapped

1. **Spacing.** 4px grid across `styles.css`; card padding 20; page padding 24/32; grid gap 16;
   table row 44; sidebar rows 34; nav scroll and footer fixed; mobile footers reflow.
2. **Colour.** New ramp in `styles.css` and `secureflowTheme.ts` (then `npm run theme:build`
   and `npm run check:theme`); remove sheen, particles, shader, orbit, glows, gradient text and
   the scroll-progress bar; severity as tick and word.
3. **Icons.** lucide only, 16px, 1.5 stroke, one column; drop decorative KPI icons, the
   `Sparkles`, the `⬡` and `●` glyphs.
4. **Copy.** Page titles from the route (`Security overview`, `Incident response`); greeting
   removed; placeholders fixed; duplicate actions removed; landing claims corrected or dropped.
5. **Type.** Scale and weights above; mono for figures; headers sentence case; tracking zero
   below 18px.
6. **Layout.** Overview becomes a watch board; Network loses two of three equal charts; table
   density; detail pages get the case header. Sections and order stay.
7. **Details.** Status language, quiet counts, chart hierarchy, hover and focus states, nested
   radii, one chart accent.
8. **Visuals.** No generated images in the app. The landing hero becomes a faithful, code-built
   view of the real console instead of a fake window with a glowing border.
9. **Motion.** Keep: 120ms colour and surface transitions, menu and dialog fade, one route fade.
   Remove: reveals, loops, hover lifts, stagger, blur.

---

## 6. What will not change

- `App.tsx` routes, lazy loading and guards; `api.ts`, `auth.tsx`, `hooks.ts`.
- Any endpoint, payload, permission, CSRF header, session or tenant behaviour.
- Backend, SDK, database, migrations, scripts.
- Astryx components and their imports; no `@astryxdesign/charts` or `/lab`.
- Domain components: badges, tables, dialogs, toasts, charts stay application owned.
- Test hooks and accessible names that the Playwright suite asserts on, unless the assertion is
  about copy that this plan changes on purpose (then the spec changes with it).
- No new runtime dependency. No new data. No invented numbers.

---

## 7. Sequence

| Stage | Surface | Why this order |
| --- | --- | --- |
| A | Tokens, shell, page header, nav, table and badge primitives, motion | One change that reaches every page |
| B | Overview | The screen the product is judged by; proves the direction |
| C | Queue pages: Incidents, Detections, Monitoring, Assets, Vulnerabilities, Investigations, Intel, Network, Forensics, Data protection, Phishing | All read from the same primitives |
| D | Records and programme: incident, investigation, website, simulation detail, TriShield, Settings, People, Demo data, Automation, Reports, Simulations | Heavier screens, one at a time |
| E | Public: landing, login, signup, recovery, verification, legal | Heaviest slop, and independent of the console |

Stopping after A and B gives a coherent product you can judge before the remaining twenty
screens are touched.

---

## 8. Verification

- `npm run typecheck`, `npm run build`, `npm run check:astryx`.
- `npm run test:a11y` (axe, 18 routes x 2 themes, serious and critical must stay at zero) plus
  a manual keyboard pass on the shell, a table and a dialog.
- Contrast measured on every new text pair in both themes before the axe run.
- Screenshot set at 1440 and 390, dark and light, compared against this audit's list: every
  finding above must be gone, and nothing new may appear.
- The full Playwright suite, since copy changes can break name-based locators.
- `npm run scan:secrets` unchanged; no secret ever appears in a style or a comment.

---

## 9. Open questions

1. **Palette.** Adopt the graphite and ink direction above (recommended), or keep the current
   blue-navy and mint ramp and only remove the decoration? The second is smaller and keeps
   `docs/SECUREFLOW_DESIGN_SYSTEM.md` accurate; the first is what makes it stop looking like a
   template.
2. **Landing claims.** The stat band has two numbers that no longer match the product (41
   tables, 5 scenarios). Remove the band, or let me replace it with facts you confirm?
3. **Scope of the first delivery.** Stages A and B, or all five stages before you review?

---

## 10. Repairs after the first implementation

Recorded 8 December 2026, after the implemented redesign failed 27 of the 92 Playwright
checks. Three distinct causes, three different responses.

### 10.1 Light theme failed contrast on every route

`--color-faint` was set to `#6e756e` for the light theme. On the new warm surfaces that is
4.23:1 on `--color-base`, 4.26:1 on `--color-panel-2` and 4.50:1 on `--color-canvas`, all at
or under the 4.5:1 floor for the 11px text that uses it. It is now `#666d66`: 4.75:1, 4.79:1,
5.05:1 and 5.32:1 on the same four surfaces. This is a palette value, not a new colour, and it
is the only contrast change.

### 10.2 Metrics showed zero when they were below the fold

`AnimatedMetric` started its count only when the element intersected the viewport. A metric
pushed off screen therefore displayed `0` while the `.sr-only` value exposed to assistive
technology read the real number. On `/reports` the fourth metric sat at `top: 718` in a 720px
viewport. The component now settles silently after 500ms if it has not entered view, so the
visible and accessible values can never disagree; a metric that is on screen still counts up
as before.

### 10.3 Contracts the implementation dropped while the components kept rendering them

Five animation names disappeared from `styles.css` (`row-in`, `chart-draw`, `chart-fade`,
`section-in`, `ambient-drift`), and `.fluid-layer`, `.fluid-glow` and `.fluid-canvas` lost
their rules entirely, so the ambient canvas sat in normal flow at 300x150 and pushed every page
down about 150px. The components still render all of it.

Restored: the ambient layer's positioning, the five animations, and the first-ten-rows rule,
all inside `@media (prefers-reduced-motion: no-preference)` so the reduced-motion path is
unchanged.

**This conflicts with section 3.5**, which proposed removing the per-section stagger and the
drifting blobs as decoration. The two sides cannot both hold: `motion.spec.ts` asserts the
stagger, the drift and the chart draw, and deleting the CSS leaves `CyberFluidBackground` and
the chart components rendering markup nothing styles. Until that test file is revised, the
contract wins. If the stricter direction is still wanted, do it as one change: delete
`CyberFluidBackground` from the shell, remove the stagger rules and the drift keyframes, and
rewrite the three assertions in the same commit.

### 10.4 One test updated rather than the code

`the active tab pill moves` asserted that a measured `.tab-pill` element is visible and slides.
This implementation replaced the glowing pill with the selected tab's underline and hides the
pill element deliberately, which section 3.5 asks for. The test now checks that the underline
marker follows the click and the arrow keys, and keeps every keyboard and panel assertion. It
was not skipped or loosened.

### 10.5 Result

`npx playwright test --project=chromium`: 92 tests, 92 passed, 0 failed, 4.1 minutes.
`npm run typecheck` clean, `npm run build` success.

### 10.6 The scan could sample an entrance animation mid fade

When the suite was re-run after the backend TriShield work, `/simulations has no serious
violations in light` failed once. Axe reported `#447a60` on `#e6eee8` (4.22:1) and `#51836b`
on `#e7efe9` (3.72:1) for the green `synthetic` badge. Those are not theme colours: the theme
pair is `#2F6B4F` on `#E3EDE6`, which measures 5.25:1, and the reported values are that pair
blended at about 88 and 78 percent opacity. The badge was sampled while its reveal row was
still fading in. The tab panel test already waited for the same reason.

`scan()` now calls a `settle()` helper that waits for finite running animations on the page,
ignores infinite ambient motion, and requires two quiet checks before running axe. No
assertion changed. `/simulations` light passed alone and the full run passed 92 of 92.
