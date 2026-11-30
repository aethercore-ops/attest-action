# AetherCore EU AI Act & CRA Compliance Attestation

[![AetherCore Compliance Badge](https://aethercore-api.com/badge/att_sample_eu_ai_cra_2026.svg)](https://aethercore-api.com/v1/verify/att_sample_eu_ai_cra_2026)

A fast, Docker-free GitHub Action for issuing tamper-evident cryptographic compliance attestations over software artifacts and Software Bills of Materials (SBOMs) for **EU AI Act** and **EU Cyber Resilience Act (CRA)** audit readiness.

Every successful run:
- Computes deterministic SHA-256 digests of your build artifact and optional CycloneDX/SPDX SBOM locally inside the runner.
- Submits a zero-PII cryptographic proof request to `POST /v1/attest` (never uploading source code or proprietary binaries), receiving an Ed25519-signed receipt with deterministic EU AI Act (Art. 11/12/15) & EU CRA (Annex I) `clause_verdicts`.
- Exports `attestation-id`, `chain-proof-sha256`, `verification-url`, `dossier-url`, `signing-key-id`, and `badge-markdown` step outputs.
- Appends a Compliance Attestation Receipt table, live SVG Trust Badge, downloadable JSON-LD Auditor Dossier link, and deterministic regulatory `clause_verdicts` matrix to the GitHub Actions Job Summary (`$GITHUB_STEP_SUMMARY`).
- **Fails closed (`exit 1`)** if credentials are missing, inputs are invalid, the API rejects the request, or the compliance verdict is not `PASS`.

---

## Why Zero-Docker & Python Stdlib Only?

- **Sub-second startup:** Runs directly as a Composite Action using `python3` standard library modules (`hashlib`, `json`, `os`, `sys`, `urllib`)—zero container builds and zero third-party `pip` dependencies.
- **Zero-PII architecture:** Only cryptographic SHA-256 digests, logical artifact names, and structured guardrail assertions leave your CI runner.
- **Public auditor receipts:** Every attestation produces a publicly verifiable receipt URL (`/v1/verify/{attestation_id}`) and an embeddable SVG trust badge (`/badge/{attestation_id}.svg`).

---

## Quick Start & Workflow Examples

Provision an API key (`ac_live_...`) at [aethercore-api.com/pricing](https://aethercore-api.com/pricing) and store it in your repository secrets as `AETHERCORE_API_KEY`.

### 1. EU AI Act Compliance Attestation

Use this workflow to record EU AI Act Article 12 logging, guardrail enforcement, and model artifact provenance on every release:

```yaml
name: EU AI Act Compliance Gate

on:
  push:
    branches: [main]

jobs:
  attest-ai-model:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build inference package
        run: |
          mkdir -p dist
          tar -czf dist/inference-gateway.tar.gz src/

      - name: Attest EU AI Act Compliance
        id: attest
        uses: aethercore-ops/attest-action@v1
        with:
          api-key: ${{ secrets.AETHERCORE_API_KEY }}
          artifact-path: dist/inference-gateway.tar.gz
          framework: EU_AI_ACT
          assertions-json: '{"article_12_logging":true,"pii_redacted":true,"human_oversight_enabled":true}'

      - name: Print Verification Receipt
        run: |
          echo "Attestation ID: ${{ steps.attest.outputs.attestation-id }}"
          echo "Ed25519 Signing Key ID: ${{ steps.attest.outputs.signing-key-id }}"
          echo "Verify Proof: ${{ steps.attest.outputs.verification-url }}"
          echo "Auditor Dossier (JSON-LD): ${{ steps.attest.outputs.dossier-url }}"
```

### 2. EU Cyber Resilience Act (CRA) Release Gate

Use `EU_CRA` to attest compiled release binaries and Annex I vulnerability/provenance controls:

```yaml
name: EU CRA Release Attestation

on:
  release:
    types: [published]

jobs:
  attest-cra-release:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build release binary archive
        run: |
          mkdir -p dist
          tar -czf dist/service-linux-amd64.tar.gz bin/

      - name: Attest EU CRA Artifact
        uses: aethercore-ops/attest-action@v1
        with:
          api-key: ${{ secrets.AETHERCORE_API_KEY }}
          artifact-path: dist/service-linux-amd64.tar.gz
          framework: EU_CRA
          assertions-json: '{"cra_annex_i_hardened":true,"signed_release":true,"known_exploited_cves":0}'
```

### 3. Combined EU AI Act + EU CRA with CycloneDX SBOM & Badge Output

Generate a CycloneDX SBOM, bind both the artifact and SBOM SHA-256 digests into a `COMBINED` hash-chained attestation, and surface the embeddable trust badge Markdown:

```yaml
name: Combined Compliance & SBOM Attestation

on:
  push:
    branches: [main]
  pull_request:

jobs:
  attest-with-sbom:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build artifact & CycloneDX SBOM
        run: |
          mkdir -p dist
          tar -czf dist/core-service.tar.gz app/
          echo '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}' > dist/sbom.cdx.json

      - name: Issue Combined Compliance Attestation
        id: compliance
        uses: aethercore-ops/attest-action@v1
        with:
          api-key: ${{ secrets.AETHERCORE_API_KEY }}
          artifact-path: dist/core-service.tar.gz
          sbom-path: dist/sbom.cdx.json
          framework: COMBINED
          assertions-json: '{"article_12_logging":true,"cra_annex_i_sbom":true,"pii_redacted":true}'

      - name: Output Badge Markdown & Auditor Dossier for Release Notes
        run: |
          echo "Chain Proof: ${{ steps.compliance.outputs.chain-proof-sha256 }}"
          echo "Signing Key ID: ${{ steps.compliance.outputs.signing-key-id }}"
          echo "Auditor Dossier: ${{ steps.compliance.outputs.dossier-url }}"
          echo "Badge Markdown: ${{ steps.compliance.outputs.badge-markdown }}"
```

---

## Action Inputs

| Input | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `api-key` | **Yes** | — | AetherCore API key (`ac_live_...`) stored as a GitHub Secret. |
| `artifact-path` | **Yes** | — | Path to the build artifact, container tarball, or release archive to hash and attest. |
| `sbom-path` | No | `""` | Optional path to a CycloneDX or SPDX SBOM file. If omitted, the deterministic empty-manifest SHA-256 digest is attested. |
| `framework` | No | `COMBINED` | Compliance framework profile: `EU_AI_ACT`, `EU_CRA`, or `COMBINED`. |
| `assertions-json` | No | `{}` | JSON object string of guardrail and regulatory assertions sealed into the proof. |
| `api-base-url` | No | `https://aethercore-api.com` | Base URL for the AetherCore Attestation API. |

---

## Action Outputs

| Output | Description |
| :--- | :--- |
| `attestation-id` | Unique cryptographic attestation receipt ID (`att_<24_hex>`). |
| `chain-proof-sha256` | SHA-256 hash-chained proof digest linking this attestation to your tenant ledger. |
| `verification-url` | Public zero-PII verification receipt URL (`https://aethercore-api.com/v1/verify/att_...`). |
| `dossier-url` | Downloadable JSON-LD Auditor Evidence Pack URL (`https://aethercore-api.com/v1/verify/att_.../dossier.json`) containing the receipt, deterministic EU AI Act / CRA clause verdict matrix, canonical Ed25519 signed payload, and offline verification instructions. |
| `signing-key-id` | 16-character lowercase hex Ed25519 signing key identifier (`SHA-256(raw_32byte_public_key)[:16]`), matching the `kid` field in `/.well-known/jwks.json`. |
| `badge-markdown` | Ready-to-embed Markdown SVG trust badge linked to the public verification receipt. |

---

## Offline Ed25519 Cryptographic Verification

Every receipt issued by `POST /v1/attest` is asymmetrically signed with **Ed25519** so external auditors, enterprise customers, and air-gapped CI gates can verify evidence packs offline without querying AetherCore at audit time:

- **RFC 8037 OKP Ed25519 JWK Set (`/.well-known/jwks.json`):** [https://aethercore-api.com/.well-known/jwks.json](https://aethercore-api.com/.well-known/jwks.json) — look up the key whose `kid` matches the `signing-key-id` action output (`kty: "OKP"`, `crv: "Ed25519"`, `alg: "EdDSA"`).
- **SubjectPublicKeyInfo PEM Public Key (`/.well-known/aethercore-pubkey.pem`):** [https://aethercore-api.com/.well-known/aethercore-pubkey.pem](https://aethercore-api.com/.well-known/aethercore-pubkey.pem) — verify `SHA-256(raw_public_key)[:16] == signing-key-id`.
- **Auditor Evidence Pack (`dossier-url`):** Download the self-contained JSON-LD dossier (`GET /v1/verify/{attestation_id}/dossier.json`) and verify `cryptographic_proof.ed25519_signature_b64` over the compact sorted-keys UTF-8 JSON serialization of `cryptographic_proof.signed_payload`.

---

## Trust Badge Preview

Each attestation produces a live, dark-mode SVG shield badge ready for `README.md`, release notes, or enterprise Trust Centers:

```markdown
[![AetherCore Compliance Verified](https://aethercore-api.com/badge/att_0123456789abcdef01234567.svg)](https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567)
```

---

## Get an API Key & Documentation

- **Plans & API Keys:** [https://aethercore-api.com/pricing](https://aethercore-api.com/pricing)
- **Live Signed Sample Auditor Dossier:** [https://aethercore-api.com/sample-dossier](https://aethercore-api.com/sample-dossier)
- **Enterprise Trust Center:** [https://aethercore-api.com/trust](https://aethercore-api.com/trust)
- **Developer Docs & Interactive Sandbox:** [https://aethercore-api.com/docs](https://aethercore-api.com/docs)

---

## License

Licensed under the [MIT License](LICENSE) &copy; AetherCore Systems.
