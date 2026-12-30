# ProofCore GUI — 500 innovations

A numbered list of 500 real, technical innovations for the interface, security, resources, performance, user experience and engineering.

**Legend:** ✅ = present in the current app and implemented and verified during this project (real tests or measurements; 196 items). 🧭 = concrete, technical proposal for a later stage, not implemented yet (304 items). ✅ items are only things that exist in the current code and were checked. The local Playwright harness used during development is not part of this repository.

## 1. Navigation and smart menus (1–35)

1. ✅ Floating rounded sidebar inset 12 px from window edges — `app-shell.tsx`
2. ✅ Pinned expanded sidebar 240 px by default
3. ✅ Collapsible 64 px icon rail
4. ✅ Hover expands the rail as an overlay without shifting content
5. ✅ Focus-within expands the rail for keyboard users
6. ✅ Pin/unpin toggle persisted in `localStorage`
7. ✅ Pin button blurs on unpin so the rail collapses immediately
8. ✅ Collapsed rail icons centered on the 32 px axis
9. ✅ Accessible names and native titles on collapsed nav items
10. ✅ Active item gradient pill with left accent bar and ring
11. ✅ Per-item keyboard hint (G P, G R, G V, G S, G G)
12. ✅ Command palette toggled with Ctrl/Cmd+K
13. ✅ Header "Jump to… Ctrl K" trigger on desktop
14. ✅ Mobile header search button opens the palette
15. ✅ Live multi-token filtering over label, hint and keywords
16. ✅ Commands grouped into Navigate and Actions
17. ✅ Command icons, descriptions and shortcut chips
18. ✅ ArrowUp/ArrowDown cycling with wrap-around
19. ✅ Enter runs the active command; Esc closes; palette closes after running
20. ✅ Pointer hover selects and the active option scrolls into view
21. ✅ ARIA combobox/listbox/option with `aria-activedescendant`
22. ✅ Palette query and selection reset when closed; input autofocused
23. ✅ Global G-then-letter shortcuts for all five screens
24. ✅ Shortcuts suppressed in inputs, textareas, selects and contenteditable
25. ✅ Mobile active tab expands into a labelled pill
26. ✅ Mobile idle tabs show icons with screen-reader labels
27. ✅ Mobile nav hides while scrolling down
28. ✅ Mobile nav returns on scroll up, near the top, or at page bottom
29. ✅ Hidden state resets on navigation
30. ✅ Safe-area inset padding on the mobile nav
31. ✅ Gradient active state on the mobile nav
32. ✅ Scroll listener throttled with `requestAnimationFrame`
33. ✅ Skip-to-content link before the shell
34. ✅ Mobile brand home button returns to Projects
35. ✅ Command palette empty-state message

## 2. Visual design and layout (36–95)

36. ✅ Three-layer radial glow canvas in the light theme
37. ✅ Stronger glow canvas in the dark theme
38. ✅ Masked dot-grid texture behind content
39. ✅ `color-scheme` light/dark for native controls
40. ✅ Gradient brand mark tile with inset ring and shadow
41. ✅ Gradient page titles
42. ✅ Gradient primary buttons with tinted shadow
43. ✅ Hover lift and primary ring on project cards
44. ✅ Hover lift on welcome feature cards
45. ✅ Hover lift on guide step cards
46. ✅ Gradient verdict icon tiles in Guide and Verify
47. ✅ Gradient step-number badges in Guide
48. ✅ Gradient step icon tiles in Guide
49. ✅ Welcome hero radial glow
50. ✅ Welcome hero gradient headline
51. ✅ Unlock screen split hero panel with benefits
52. ✅ Restore screen split hero panel with recovery notes
53. ✅ Onboarding progress rail with current step highlight
54. ✅ Onboarding two-column passphrase fields
55. ✅ Onboarding six-column recovery-word grid at `xl`
56. ✅ Gradient surface on the floating sidebar
57. ✅ Gradient fingerprint card in the sidebar footer
58. ✅ Sidebar footer privacy caption
59. ✅ Gradient active row in the command palette
60. ✅ Backdrop blur behind the command palette
61. ✅ Toasts offset below the floating header
62. ✅ Fade-in transition between screens
63. ✅ Reduced-motion override for transitions and animations
64. ✅ Teal selection highlight
65. ✅ Thin styled scrollbars with hover state
66. ✅ Fluid shell with 12 px edge margins at every width
67. ✅ Responsive multi-column grids for Projects, Security, Register, Verify, Version
68. ✅ Three-column Guide steps and FAQ at `xl`
69. ✅ Standalone Guide widened to `max-w-7xl`
70. ✅ Standalone Verify widened to `max-w-7xl`
71. ✅ Verification report widened to `max-w-7xl`
72. ✅ Subtle hover ring on FAQ cards
73. ✅ Gradient active state on sidebar items
74. ✅ Glass pill top bar with backdrop blur
75. ✅ Floating pill bottom navigation on mobile
76. ✅ Compact 4/8/12/16 spacing scale across cards
77. ✅ Consistent rounded-2xl cards and pill controls
78. ✅ Status badges with semantic colors (Proven / Pending / Local)
79. ✅ Network badge dot colors per state
80. ✅ Empty-state iconography via Lucide icons
81. ✅ Dark theme parity for the new gradients
82. ✅ Icon size normalization across buttons
83. ✅ Sticky page header inside the app shell
84. ✅ Sidebar height based on `100dvh`
85. ✅ Sticky top bar offset matching the sidebar inset
86. ✅ Layout measured at 1920 px: 12 px right edge gap (main 1644 px)
87. ✅ Layout measured at 1280 px: full-width fill
88. ✅ Layout measured at 360 px: no horizontal overflow
89. ✅ Palette anchored near the top on desktop
90. ✅ Palette rounded-2xl with layered shadow
91. ✅ Shortcut chips rendered with monospace `kbd` styling
92. ✅ Focus-visible ring token on custom controls
93. ✅ Muted/foreground contrast tokens from the shadcn preset
94. ✅ Gradient brand icon on lock/restore hero cards
95. ✅ Eyebrow labels above card titles for hierarchy

## 3. Accessibility and inclusion (96–130)

96. ✅ Skip-to-content link
97. ✅ ARIA combobox/listbox pattern in the palette
98. ✅ `aria-current="page"` on active navigation
99. ✅ `aria-label` on icon-only mobile tabs
100. ✅ `aria-label` on pin, palette, lock and theme buttons
101. ✅ `aria-pressed` on the sidebar pin toggle
102. ✅ `sr-only` DialogTitle for palette screen readers
103. ✅ Focus-visible rings on nav, palette and custom buttons
104. ✅ `prefers-reduced-motion` media query
105. ✅ Native `title` tooltips on collapsed nav items
106. ✅ Semantic landmarks: aside, nav, header, main
107. ✅ `label htmlFor` associations across forms
108. ✅ Field-level invalid styling and error text
109. ✅ Alert components announce failures inline
110. ✅ Keyboard-only navigation of all five screens
111. ✅ Keyboard-only command palette operation
112. ✅ Escape closes dialogs and the palette
113. ✅ Focus returns to trigger when dialogs close (base-ui)
114. 🧭 Roving tabindex with arrow keys inside the sidebar nav
115. 🧭 "Skip to navigation" link
116. 🧭 Screen-reader route announcer (`aria-live="polite"`)
117. 🧭 `prefers-contrast: more` styles with stronger borders
118. 🧭 Focus-visible styles for links inside cards
119. 🧭 Accessible descriptions for every shortcut chip
120. 🧭 Announce toast messages through an aria-live region
121. 🧭 `aria-describedby` for hint/error text on inputs
122. 🧭 `lang` attributes for untrusted file names
123. 🧭 Keyboard shortcut help dialog (press `?`)
124. 🧭 Localize UI strings (English first, RTL-ready shell)
125. 🧭 Right-to-left layout support for Persian
126. 🧭 Reduced-transparency fallback for backdrop blur
127. 🧭 Visible focus indicator on the brand home button
128. 🧭 Minimum 44 px touch targets on the mobile nav
129. 🧭 Screen-reader tests with axe-core in Playwright
130. 🧭 Forced-colors (Windows high contrast) stylesheet

## 4. Security and privacy (131–205)

131. ✅ Strict CSP with self-only scripts and styles
132. ✅ No JavaScript cryptography; all primitives in Rust
133. ✅ Tauri window drag-and-drop disabled
134. ✅ Auto-lock after inactivity with `vault-locked` event
135. ✅ Android FLAG_SECURE blocks screenshots and recents preview
136. ✅ Android Storage Access Framework only; no broad storage permission
137. ✅ No telemetry, remote scripts, or remote fonts
138. ✅ Bundled Inter font served from app assets
139. ✅ Untrusted names rendered inside `<bdi>` elements
140. ✅ Recovery words shown once with copy blocked
141. ✅ Recovery words cleared from React state after onboarding
142. ✅ Calendar and explorer URLs validated https-only
143. ✅ Backup encrypted with the 24 recovery words only
144. ✅ Previous vault kept as encrypted `vault.previous` on replace
145. ✅ Device revocation file export for verifiers
146. ✅ Fingerprint shown as QR plus copy button
147. ✅ Lock button always reachable from the header
148. ✅ Verify flow works without unlocking
149. 🧭 Lock the vault automatically when the window loses focus (optional)
150. 🧭 Configurable idle-lock timeout in Security
151. 🧭 Passphrase strength meter with entropy estimate
152. 🧭 Offline mode toggle blocking all network calls
153. 🧭 Certificate pinning option for calendar endpoints
154. 🧭 Proxy configuration for Tor/SOCKS5
155. 🧭 Secure memory zeroization audit on all Rust buffers
156. 🧭 `mlock`/`VirtualLock` for key material pages
157. 🧭 Constant-time comparison audit for fingerprints
158. 🧭 Fuzz targets for the bundle parser
159. 🧭 Fuzz targets for the backup decryptor
160. 🧭 Fuzz targets for the QR/SVG renderer
161. 🧭 Dependency vulnerability scanning (`cargo audit`, `npm audit`)
162. 🧭 SBOM generation for release builds
163. 🧭 Reproducible build verification
164. 🧭 Code signing for Windows and macOS artifacts
165. 🧭 Android Play Integrity / keystore attestation
166. 🧭 Android biometric unlock via Keystore
167. 🧭 Windows Hello unlock via TPM
168. 🧭 Hardware-backed device key option
169. 🧭 Passphrase change flow with re-encryption
170. 🧭 Recovery-word re-verification before backup export
171. 🧭 Per-export passphrase for sensitive bundles
172. 🧭 Clipboard auto-clear for copied fingerprints
173. 🧭 "Reveal fingerprint" toggle to reduce shoulder surfing
174. 🧭 Screenshot protection flag on desktop where supported
175. 🧭 Lock-on-suspend and lock-on-screen-lock hooks
176. 🧭 Tamper-evident local audit log of actions
177. 🧭 Signed release notes and update channel verification
178. 🧭 Tauri updater with signature checks
179. 🧭 Rate limiting on passphrase attempts in the UI
180. 🧭 Exponential backoff after failed unlocks
181. 🧭 Memory-only session key option
182. 🧭 Explicit "lock and clear clipboard" action
183. 🧭 Redaction of secrets in error messages
184. 🧭 Log-scrubbing tests ensuring no secrets leak
185. 🧭 Local CSP report-only monitoring
186. 🧭 Subresource integrity checks for bundled assets
187. 🧭 Permission audit for Tauri capabilities
188. 🧭 Path-traversal tests on bundle extraction
189. 🧭 Zip-bomb limits on bundle import
190. 🧭 Symlink handling policy for folder registration
191. 🧭 TOCTOU checks when hashing large folders
192. 🧭 Offline verification checklist in the UI
193. 🧭 Device key rotation flow
194. 🧭 Multi-device pairing approval flow
195. 🧭 Revocation list import on the owner side
196. 🧭 Trusted-root management UI for RFC 3161
197. 🧭 Headers-file provenance hints
198. 🧭 Explorer quorum explanation and trust warning
199. 🧭 "Verify on a clean machine" guidance card
200. 🧭 Optional air-gapped export mode
201. 🧭 Tamper detection for config files
202. 🧭 Atomic writes for all vault/config files
203. 🧭 Backup integrity self-test after save
204. 🧭 Restore dry-run validation step
205. 🧭 Security changelog per release

## 5. Performance and reliability (206–250)

206. ✅ Code-split lazy loading for Guide, Register, Security, Verify, Version
207. ✅ Suspense fallback while a screen chunk loads
208. ✅ Main bundle reduced from ~566 KB to ~493 KB (gzip ~156 KB)
209. ✅ rAF-throttled scroll handling in the shell
210. ✅ Local font subsets loaded from app assets
211. 🧭 Prefetch screen chunks on nav hover/focus
212. 🧭 Bundle-size budget check in CI
213. 🧭 Memoize expensive verification report sections
214. 🧭 Virtualize long project lists beyond 200 items
215. 🧭 Incremental hashing progress for large folders
216. 🧭 Background sync scheduling diagnostics
217. 🧭 Retry with jitter for calendar submissions
218. 🧭 Offline queue persistence for submissions
219. 🧭 Network-status backoff strategy
220. 🧭 Indexed metadata store for projects
221. 🧭 Streaming zip export to avoid memory spikes
222. 🧭 Checksum verification after export
223. 🧭 Crash-safe temp files for exports
224. 🧭 Startup timing marks via the Performance API
225. 🧭 Memory usage indicator in diagnostics
226. 🧭 App self-test screen (vault, key, network)
227. 🧭 Log rotation and size cap
228. 🧭 Graceful handling of disk-full errors
229. 🧭 Permission-denied guidance for file pickers
230. 🧭 Cancellation for long-running register/export
231. 🧭 Progress events for hashing/encryption stages
232. 🧭 Debounced window resize handling
233. 🧭 `content-visibility` for offscreen cards
234. 🧭 Font-display swap strategy verification
235. 🧭 Lazy QR/image rendering
236. 🧭 Reduced DOM depth in large tables
237. 🧭 Rust release profile tuning (LTO, strip)
238. 🧭 Startup benchmark regression test
239. 🧭 IPC payload size checks
240. 🧭 Streaming responses for large reports
241. 🧭 Connection pooling for explorer requests
242. 🧭 DNS timeout limits
243. 🧭 Parallel calendar submission with bounded concurrency
244. 🧭 Cache for explorer block headers
245. 🧭 Header cache integrity check
246. 🧭 Stale-while-revalidate for explorer data
247. 🧭 Mobile pause/resume lifecycle handling
248. 🧭 Battery-aware sync deferral on Android
249. 🧭 Metered-connection awareness
250. 🧭 Performance budget dashboard in docs

## 6. UX flows and content (251–305)

251. ✅ Six-step guide from files to proof
252. ✅ Four-verdict explainer with color coding
253. ✅ "What a proof says / does not say" comparison
254. ✅ FAQ covering timing, witnesses, partial export, recovery
255. ✅ Safety rules card
256. ✅ Quick-action card at the end of the guide
257. ✅ Welcome feature cards explaining the local-first model
258. ✅ Welcome secondary link to the guide
259. ✅ Unlock hero benefits list
260. ✅ Restore hero recovery notes
261. ✅ Onboarding left rail with step descriptions
262. ✅ Onboarding reassurance that there is no password reset
263. ✅ Progress indicator on mobile onboarding
264. ✅ Empty projects state with first steps
265. ✅ Suspended registration explanation keeps earlier projects safe
266. ✅ Unverified bundle warning copy in the verify form
267. ✅ Problems and Notes sections always shown in results
268. ✅ "Verify another" loop after a verdict
269. ✅ Toast notifications for lock and background sync
270. 🧭 Interactive first-run checklist with completion state
271. 🧭 Contextual help tooltips on technical terms
272. 🧭 Searchable FAQ in Guide
273. 🧭 "What changed since last check" summary on Projects
274. 🧭 Inline explanation of Bitcoin confirmation depth
275. 🧭 Live estimate/countdown for pending proofs
276. 🧭 Guided tour highlighting new features after updates
277. 🧭 Keyboard shortcut cheat-sheet modal
278. 🧭 Recent activity timeline on Projects
279. 🧭 Draft notes per project
280. 🧭 Project tags and filtering
281. 🧭 Sort options for projects (name, date, status)
282. 🧭 Bulk actions for multiple versions
283. 🧭 Clearer distinction between device time and UTC
284. 🧭 Copyable proof summary text for emails
285. 🧭 Shareable verification instruction template
286. 🧭 Pre-export checklist for verifiers
287. 🧭 Explain partial-export disclosure counts in results
288. 🧭 Human-readable error catalog with fixes
289. 🧭 Recovery mode walkthrough with screenshots
290. 🧭 Device management guidance text
291. 🧭 Calendar/explorer presets by region
292. 🧭 Test-connection button for each calendar
293. 🧭 Latency display for explorers
294. 🧭 Warning when all calendars are unreachable
295. 🧭 Export history per version
296. 🧭 Witness invitation text template
297. 🧭 Inline diff of files between two versions
298. 🧭 Version message templates
299. 🧭 Auto-suggested message from file changes
300. 🧭 Typed confirmation for destructive actions
301. 🧭 Empty state for revoked devices
302. 🧭 Guidance after restoring on a new device
303. 🧭 Explain the fingerprint equality check result
304. 🧭 Better microcopy for passphrase mismatch
305. 🧭 Localized date-formatting preference

## 7. Verification and proof UX (306–350)

306. ✅ Four verdicts with strict color semantics
307. ✅ Green "Verified" only for VALID
308. ✅ Tampered bundles always INVALID in tests
309. ✅ Missing fingerprint yields UNVERIFIABLE
310. ✅ Local RFC 3161 path verified
311. ✅ Public OTS verification against calendars
312. ✅ Header source selection (explorers / headers file / none)
313. ✅ Trusted roots and revocations collapsible section
314. ✅ Optional extraction to a new folder
315. ✅ Existing folders never overwritten
316. ✅ Extraction path shown in the result
317. ✅ Unicode file names displayed safely
318. ✅ File count and message shown in results
319. ✅ Fingerprint match statement in the report
320. ✅ Verify without unlocking
321. ✅ Standalone verify accessible from the unlock screen
322. 🧭 Visual timeline of timestamp proofs
323. 🧭 Per-check pass/fail checklist with icons
324. 🧭 Expandable raw proof details
325. 🧭 Export verification report as PDF/text
326. 🧭 Re-check pending proof button with progress
327. 🧭 QR scan of a fingerprint from another device
328. 🧭 Drag-and-drop a bundle onto the verify screen
329. 🧭 Recent bundles list (paths only, opt-in)
330. 🧭 Explain why headers inside a bundle are untrusted
331. 🧭 Show explorer agreement ratio per block header
332. 🧭 Show confirmation depth and block height
333. 🧭 Show calendar receipt timestamps
334. 🧭 Show RFC 3161 authority chain details
335. 🧭 Show revocation check result explicitly
336. 🧭 Warn when verifying with zero trusted roots
337. 🧭 Batch verification of multiple bundles
338. 🧭 Compare two bundles side by side
339. 🧭 File-level hash display in the report
340. 🧭 Manifest diff between bundle and extracted files
341. 🧭 Copyable verdict summary
342. 🧭 Step-by-step verification progress indicator
343. 🧭 Timeout handling with a clear network error
344. 🧭 Offline verification mode guidance
345. 🧭 Warning for partial disclosure in the verdict
346. 🧭 Highlight mismatched files in red
347. 🧭 Plain-language explanation of pending vs unverifiable
348. 🧭 "What to do next" actions per verdict
349. 🧭 Accessibility labels for verdict status regions
350. 🧭 Automated fixtures for every verdict path

## 8. Data, backup and key management (351–395)

351. ✅ Encrypted backup export from Security
352. ✅ Restore from backup with 24 words plus a new passphrase
353. ✅ Replace-existing restore keeps `vault.previous`
354. ✅ Device list with a "This device" marker
355. ✅ Revoke device with confirmation dialog
356. ✅ Save revocation file for verifiers
357. ✅ Idle auto-lock with activity tracking
358. ✅ Touch activity throttled to one call per 15 seconds
359. ✅ Fresh device key on restore
360. ✅ Same fingerprint preserved across restore
361. 🧭 Backup format versioning and migration
362. 🧭 Backup integrity checksum display
363. 🧭 Backup reminder banner (last backup age)
364. 🧭 Scheduled local backup rotation
365. 🧭 Encrypted export of the device list
366. 🧭 QR-based device pairing for a new device
367. 🧭 Passphrase rotation without changing the fingerprint
368. 🧭 Recovery-word verification before backup export
369. 🧭 Shamir split of recovery words (optional)
370. 🧭 Hardware security key support
371. 🧭 OS keychain integration for convenience unlock
372. 🧭 Secure erase of old vault on user request
373. 🧭 Vault health diagnostics (permissions, disk)
374. 🧭 Migration path when the vault format bumps
375. 🧭 Locked-vault file-picker safety check
376. 🧭 Detect a copied vault folder on another machine
377. 🧭 Warn when the vault is on a synced folder (OneDrive/Dropbox)
378. 🧭 Backup file names with timestamp and device id
379. 🧭 Duplicate backup detection
380. 🧭 Restore preview (project count, fingerprint)
381. 🧭 Revoked-device signing refusal explanation
382. 🧭 Device rename/label support
383. 🧭 Last-seen metadata per device
384. 🧭 Export/import settings without secrets
385. 🧭 Calendar/explorer config backup
386. 🧭 Config validation with actionable errors
387. 🧭 Minimum one calendar / two explorers enforcement
388. 🧭 Reset addresses to defaults action
389. 🧭 Per-project encryption key rotation
390. 🧭 Key-derivation parameter upgrade path
391. 🧭 Secure deletion option for exported plaintext
392. 🧭 Auto-lock on sleep for desktop
393. 🧭 Lock state persistence across restart
394. 🧭 Multi-vault support per device
395. 🧭 Vault backup to removable drive helper

## 9. Desktop and Android platform (396–435)

396. ✅ Tauri 2.13 desktop and Android from one codebase
397. ✅ Window default 1280×840 centered
398. ✅ Minimum window size 380×600
399. ✅ Android edge-to-edge insets handled in MainActivity
400. ✅ Android debug application id suffix
401. ✅ Android build notes for NDK/JDK environment in README
402. 🧭 Remember window size and position
403. 🧭 Native title-bar theme matching the app theme
404. 🧭 macOS vibrancy/translucent sidebar
405. 🧭 Windows 11 Mica backdrop option
406. 🧭 System tray with quick lock
407. 🧭 Global shortcut for lock
408. 🧭 App menu with keyboard shortcuts
409. 🧭 Deep links to open a bundle for verification
410. 🧭 File association for `.proof` bundles
411. 🧭 Opt-in drag-and-drop bundles on desktop
412. 🧭 Android share-sheet target for bundles
413. 🧭 Android back button closes dialogs, then navigates
414. 🧭 Android predictive back support
415. 🧭 Android biometric prompt
416. 🧭 Android keystore-backed device key
417. 🧭 Android adaptive icon and splash screen
418. 🧭 Android release signing configuration
419. 🧭 Windows installer (MSI/NSIS) signing
420. 🧭 Auto-update with signature verification
421. 🧭 Linux AppImage/deb packaging
422. 🧭 macOS notarization
423. 🧭 Platform-specific file-picker filters
424. 🧭 Mobile haptic feedback on actions
425. 🧭 Mobile keyboard avoidance for forms
426. 🧭 Tablet two-pane layout
427. 🧭 Foldable-device layout handling
428. 🧭 Android widget for quick verify
429. 🧭 Windows jump list for recent projects
430. 🧭 macOS Touch Bar / quick actions
431. 🧭 CLI companion sharing the vault format
432. 🧭 Headless verification mode
433. 🧭 Portable mode (data beside the executable)
434. 🧭 Environment-based data-directory override
435. 🧭 Opt-in crash reporting with redaction

## 10. Testing, CI, docs and operations (436–500)

436. ✅ Rust unit and integration tests for vault, backup, lock, devices
437. ✅ Real Tauri mock IPC tests for register/export/verify
438. ✅ Playwright UI suite covering desktop and mobile flows
439. ✅ Smart-navigation Playwright suite (palette, rail, shortcuts)
440. ✅ Wide-screen layout measurements at 1920 px
441. ✅ Real Android device test results recorded in README
442. ✅ Zero console errors enforced in UI suites
443. ✅ README architecture, security and build notes
444. ✅ Innovations backlog document (this file)
445. 🧭 GitHub Actions CI for `cargo test`
446. 🧭 CI for `tsc`, ESLint and Vite build
447. 🧭 CI for Playwright suites on Linux and Windows
448. 🧭 CI for Android debug/release builds
449. 🧭 CI for Tauri desktop bundles on all platforms
450. 🧭 Dependency update automation (Dependabot/Renovate)
451. 🧭 `cargo clippy -D warnings` gate
452. 🧭 `cargo fmt --check` gate
453. 🧭 Prettier check gate
454. 🧭 Strict TypeScript settings audit
455. 🧭 Visual regression snapshots for key screens
456. 🧭 Accessibility regression tests with axe
457. 🧭 Unit tests for command-palette filtering
458. 🧭 Unit tests for shortcut sequence handling
459. 🧭 Unit tests for sidebar preference persistence
460. 🧭 E2E test for the theme action in the palette
461. 🧭 E2E test for reduced-motion mode
462. 🧭 E2E test for high-contrast mode
463. 🧭 Load test with 100+ projects
464. 🧭 Large-folder registration benchmark
465. 🧭 Network-failure injection tests
466. 🧭 Fuzz CI job with corpus storage
467. 🧭 Mutation testing for verification rules
468. 🧭 SPEC.md test vectors checked in CI
469. 🧭 Cross-version bundle compatibility tests
470. 🧭 Android FLAG_SECURE instrumentation test
471. 🧭 SAF flow tests on an emulator matrix
472. 🧭 Windows DPI scaling tests at 100/125/150/200%
473. 🧭 Small-window 380×600 flow tests
474. 🧭 Pseudo-localization test with long strings
475. 🧭 Opt-in crash-free session metric
476. 🧭 Structured logging with redaction
477. 🧭 Diagnostic bundle export for support
478. 🧭 In-app changelog viewer
479. 🧭 About dialog with versions and licenses
480. 🧭 Third-party license attributions page
481. 🧭 Release checklist template
482. 🧭 Threat model document
483. 🧭 Security policy and disclosure process
484. 🧭 Architecture decision records (ADRs)
485. 🧭 Contribution guide
486. 🧭 Code ownership map
487. 🧭 API documentation for Tauri commands
488. 🧭 Rustdoc publishing
489. 🧭 Bundle-format spec tests with `verify.py`
490. 🧭 Golden fixtures for verdict screens
491. 🧭 Backup compatibility fixtures
492. 🧭 Performance benchmarks in CI
493. 🧭 Bundle-size tracking in CI
494. 🧭 Auto-generated documentation screenshots
495. 🧭 Persian translation of the README
496. 🧭 User manual PDF export
497. 🧭 Offline help bundled with the app
498. 🧭 FAQ update workflow
499. 🧭 Telemetry-free usage survey (external)
500. 🧭 Roadmap published with milestones
