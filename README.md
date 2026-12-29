# LedgerWell Verification Service (Abel Gutu Jemal) — Verify OS

Official corporate website and interactive in-browser cryptographic receipt & boundary verifier for **LedgerWell Verification Service (Abel Gutu Jemal)** (`Verify OS`).

**Live site:** https://trustzeledgers.github.io/ledgerwell-site/

Zero frameworks, zero build step, zero external network calls for verification. Pure HTML5, CSS3, and vanilla ES2022 JavaScript using the browser's native Web Crypto API.

## What's Included

- **`index.html`** — Brand navigation and hero, proof metrics strip (103 Lean 4.36 modules, 5,718 axiom audits, 0 `sorry`; 600+ IDE installs; 13 MCP tools + 52 prediction modes; 14 public signed receipts), interactive verifier sandbox, four commercial pillars, 1-click IDE/agent/Python quickstart tabs, and pilot audit / `LEDGERWELL_API_KEY` request form.
- **`styles.css`** — Mobile-first deep navy (`#0B1526`) and gold (`#D4AF37`) theme with responsive grids and accessible focus states.
- **`verifier.js`** — Local verification engine and UI wiring:
  - Python-exact canonical JSON serialization (`sort_keys=True`, code-point key order, exact float repr, compact and default separator encodings, `ensure_ascii` true/false).
  - Real `crypto.subtle.digest('SHA-256', ...)` over canonical payloads and raw input bytes.
  - Real `crypto.subtle.verify` Ed25519 issuer signature checks over canonical receipts using the published LedgerWell public root key.
  - `.seal.json` body hash recomputation plus receipt-to-seal SHA-256 cross-binding and `source_commitment_sha256` checks.
  - Rail-MCP `leaf_sha256` Web Crypto SHA-256 checks and structural bindings (`signed_payload == receipt.certificate`, `trust_anchor`, `kind`, required fields).
  - Fail-closed boundary rules: `anti_tbc_separates`, `p4_valid` (with z-score disclosure), `floor_boundary` priority (`NO-RECEIPT` / `P4-REFUSED` / `CI-NEGATIVE` never upgrade), recorded `verdict` / `audit_status` gates, and serial-level carbon double-count / bridge / overlap rules.
- **`samples/receipts/`** and **`samples/seals/`** — Verbatim public proof bundle artifacts (14 receipts, 13 seals) for one-click local loading.

## Verification Honesty & Scope

- **Authenticity is not a pass.** A cryptographically valid signature on a receipt that recorded `NO-RECEIPT`, `CALIBRATE`, `P4-REFUSED`, or `DOUBLE-COUNT-REFUSED` still receives a **REFUSED** boundary verdict — with the signature check honestly shown as passing.
- **Preset 1 — `Polymarket Volume (CERTIFIED-PASS)`** is an explicitly labeled **unsigned boundary scenario**. Its `source_fit` values are verbatim fields from `polymarket_volume.receipt.json` (committed by `source_fit_sha256`, verified in-browser) and `threshold = 0.3` is `prediction.taus[0]` from `polymarket_volume.seal.json`. In the original signed run, `floor_boundary` was recorded as `NO-RECEIPT` only because no `predicted_B` boundary-transfer prediction was attached; this scenario demonstrates direct threshold evaluation on the fitted floor.
- **Preset 2 — `Manifold Volume Regime Drift (NO-RECEIPT — z = 10.74)`** loads the real Ed25519-signed receipt and its seal. Signature and seal hashes pass; boundary rules refuse (`NO-RECEIPT`, `CALIBRATE`, `p4_valid = false` at `z = 10.74`).
- **Preset 3 — `Carbon Registry Cross-Bridge Double Count (DOUBLE-COUNT-REFUSED)`** loads the real cross-registry screening receipt and seal. `leaf_sha256` Web Crypto digest and seal hashes pass; `DOUBLE-COUNT-REFUSED` and `P4-REFUSED` refuse admission. Lamport-Merkle and physical-cost burn rail signatures are **not** verified in the browser — run the offline Python verifier for full rail signature checks.
- **Standalone `.seal.json` files** verify commitment SHA-256 integrity only. A seal is a pre-run commitment, never an outcome pass.

## Local Preview

Serve the folder over HTTP so `fetch()` can load sample JSON and Web Crypto is available (any static server works):

```bash
python3 -m http.server 8080
```

Then open `http://localhost:8080` in a modern browser (Chrome, Edge, Firefox, or Safari).

## Related Projects

- Proof bundle & offline verifier: https://github.com/trustzeledgers/ledgerwell-proof-bundle
- 13-tool fail-closed guardrail MCP: https://github.com/trustzeledgers/ledgerwell-mcp
- Prediction & guardrail MCP (16 free / 36 certified): https://github.com/trustzeledgers/ledgerwell-predict-mcp
- VS Marketplace: https://marketplace.visualstudio.com/items?itemName=trustzeledgers.ledgerwell-verifiers
- Open VSX: https://open-vsx.org/extension/trustzeledgers/ledgerwell-verifier

## License

MIT — see `LICENSE`. Nothing on this site is investment, legal, or regulatory advice. Carbon registry screening candidates are not a finding of double counting for any individual credit.
