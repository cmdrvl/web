# Claude Artifact Prompt — Inline Financial & SEC Verifier (`@cmdrvl/web`)

Paste this prompt into Claude (with Artifacts enabled) alongside any article + source excerpts (or an Evidence Pack JSON) to generate an interactive Grammarly-style verified page.

```text
Build an interactive React Artifact called "CMD+RVL Inline Verifier" styled like an archival financial publication (warm ivory #FCFBF8 background, crisp white article sheet, serif article body, clean sans chrome, monospace citations/numbers).

UX REQUIREMENTS ("Grammarly for Verifiable Numbers"):
1. Render the article cleanly at first with NO highlights, plus a top pill button "✓ Verify with CMD+RVL" and an "Edit Article Numbers" toggle.
2. When the user clicks "✓ Verify with CMD+RVL":
   - Detect the subject ticker/entity in the live article text and show an expandable "How It Stitches" bar showing the resolved source pack and verification timing.
   - Check every numeric and quoted claim in the LIVE article text against the canonical source pack below using a clean `VerifierEngine` adapter (structured to drop in `@cmdrvl/web` WASM `verify_ground_json` + `redline_compare`, using WebCrypto SHA-256 + exact quote/number checks inline inside Claude's sandbox).
   - Annotate inline right on the article prose:
     • Green highlight + ✓ badge = VERIFIED exact match to source filing
     • Amber highlight + ⚠ badge = Matches primary filing, but conflicts with another filing or omits key cross-filing context
     • Red wavy underline + ✕ badge = CONTRADICTS source filing (must trigger live if the user toggles "Edit Article Numbers", edits a dollar figure or count in the article, and clicks Verify again!)
     • Dotted gray underline + ? badge = Editorial / not verifiable in public filings
3. Clicking any highlighted span opens a clean popover showing:
   - Verdict pill + concise explanation
   - Verbatim source quote, filing citation, exact byte span, and clickable source link
   - For any cross-filing conflict (⚠), include a "View Side-by-Side Diff" drawer showing both source passages and an attribute-by-attribute Same-Instrument Identity Proof table.
```
