#!/usr/bin/env python3
"""Docker-free Python 3.9+ stdlib entrypoint for aethercore-ops/attest-action."""

import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API_BASE_URL = "https://aethercore-api.com"
VALID_FRAMEWORKS = ("EU_AI_ACT", "EU_CRA", "COMBINED")
EMPTY_MANIFEST_SHA256 = hashlib.sha256(b"").hexdigest()
CHUNK_SIZE = 65536
REQUEST_TIMEOUT_SECONDS = 30
_LOCALHOST_HOSTS = ("localhost", "127.0.0.1", "::1")


def _validate_api_base_url(raw_url):
    """Enforce https:// for non-localhost hosts; permit http:// strictly on localhost."""
    parsed = urllib.parse.urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        _fail("Input 'api-base-url' must include a valid host.")
    if scheme == "https":
        return
    if scheme == "http" and host in _LOCALHOST_HOSTS:
        return
    if scheme == "http":
        _fail(
            "Input 'api-base-url' must use https:// for non-localhost hosts "
            "(plaintext http:// is only permitted for localhost/127.0.0.1/::1)."
        )
    _fail("Input 'api-base-url' must start with https://.")


def _fail(message):
    """Write error message to stderr without secrets and terminate fail-closed."""
    sys.stderr.write("Error: " + message + "\n")
    sys.exit(1)


def _get_input(name, default=""):
    """Read a GitHub Action input from INPUT_* environment variables."""
    underscore_key = "INPUT_" + name.upper().replace("-", "_")
    hyphen_key = "INPUT_" + name.upper()
    for env_key in (underscore_key, hyphen_key):
        if env_key in os.environ:
            value = os.environ[env_key].strip()
            if value:
                return value
    return default


def _sanitize_single_line(value):
    """Strip newlines so GitHub Actions single-line outputs remain safe."""
    if value is None:
        return ""
    return str(value).replace("\r", " ").replace("\n", " ").strip()


def _escape_md_cell(value):
    """Escape characters that could disrupt a GitHub Flavored Markdown table cell."""
    return _sanitize_single_line(value).replace("|", "\\|").replace("`", "'")


def compute_file_sha256(file_path):
    """Compute lowercase hexadecimal SHA-256 digest of a file using fixed-size chunks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_github_outputs(output_path, outputs):
    """Write key=value output pairs to $GITHUB_OUTPUT."""
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as handle:
        for key, value in outputs.items():
            clean_value = _sanitize_single_line(value)
            handle.write(f"{key}={clean_value}\n")


def _summarize_clause_verdicts(clause_verdicts):
    """Build a concise single-line summary of deterministic regulatory clause verdicts."""
    if not clause_verdicts:
        return "none"
    parts = []
    passed = 0
    for item in clause_verdicts:
        if not isinstance(item, dict):
            continue
        clause_id = _sanitize_single_line(item.get("clause_id")) or "UNKNOWN"
        status = (_sanitize_single_line(item.get("status")) or "UNKNOWN").upper()
        if status == "PASS":
            passed += 1
        parts.append(f"{clause_id}={status}")
    if not parts:
        return "none"
    return f"{passed}/{len(parts)} PASS (" + ", ".join(parts) + ")"


def append_step_summary(
    summary_path,
    *,
    attestation_id,
    verdict,
    framework,
    artifact_name,
    artifact_sha256,
    sbom_sha256,
    chain_proof_sha256,
    signing_key_id,
    issued_at,
    verification_url,
    dossier_url,
    badge_markdown,
    clause_verdicts,
    api_base_url,
):
    """Append a Markdown compliance receipt table, clause verdicts matrix, and dossier link to $GITHUB_STEP_SUMMARY."""
    if not summary_path:
        return
    clean_base = _sanitize_single_line(api_base_url).rstrip("/")
    jwks_url = clean_base + "/.well-known/jwks.json"
    pubkey_url = clean_base + "/.well-known/aethercore-pubkey.pem"
    key_cell = f"`{_escape_md_cell(signing_key_id or 'N/A')}`"
    if clean_base:
        key_cell += f" ([JWKS]({jwks_url}) &middot; [PEM]({pubkey_url}))"

    lines = [
        "### AetherCore Compliance Attestation Receipt",
        "",
        badge_markdown,
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Attestation ID** | `{_escape_md_cell(attestation_id)}` |",
        f"| **Verdict** | **`{_escape_md_cell(verdict)}`** |",
        f"| **Framework** | `{_escape_md_cell(framework)}` |",
        f"| **Artifact** | `{_escape_md_cell(artifact_name)}` |",
        f"| **Artifact SHA-256** | `{_escape_md_cell(artifact_sha256)}` |",
        f"| **SBOM SHA-256** | `{_escape_md_cell(sbom_sha256)}` |",
        f"| **Chain Proof SHA-256** | `{_escape_md_cell(chain_proof_sha256)}` |",
        f"| **Ed25519 Signing Key ID** | {key_cell} |",
        f"| **Issued At (UTC)** | `{_escape_md_cell(issued_at)}` |",
        f"| **Verification Receipt** | [Inspect Public Proof]({_sanitize_single_line(verification_url)}) |",
        f"| **Auditor Dossier (JSON-LD)** | [Download Auditor Dossier]({_sanitize_single_line(dossier_url)}) |",
        "",
    ]

    if clause_verdicts:
        lines.extend(
            [
                "#### Deterministic Regulatory Clause Verdicts",
                "",
                "| Clause ID | Article | Control | Verdict | Evidence Basis |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for clause in clause_verdicts:
            if not isinstance(clause, dict):
                continue
            clause_id = _escape_md_cell(clause.get("clause_id") or "")
            article = _escape_md_cell(clause.get("article") or "")
            title = _escape_md_cell(clause.get("title") or "")
            status = _escape_md_cell(str(clause.get("status") or "").upper())
            evidence = _escape_md_cell(clause.get("evidence_basis") or "")
            lines.append(
                f"| `{clause_id}` | {article} | {title} | **`{status}`** | {evidence} |"
            )
        lines.append("")

    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def main():
    """Validate inputs, hash artifact/SBOM, attest via HTTPS, and emit GitHub outputs."""
    api_key = _get_input("api-key")
    if not api_key:
        _fail("Input 'api-key' is required and must not be empty.")

    artifact_path = _get_input("artifact-path")
    if not artifact_path:
        _fail("Input 'artifact-path' is required.")
    if not os.path.isfile(artifact_path):
        _fail("Artifact file not found: " + artifact_path)

    sbom_path = _get_input("sbom-path", "")
    if sbom_path and not os.path.isfile(sbom_path):
        _fail("SBOM file not found: " + sbom_path)

    framework = (_get_input("framework", "COMBINED") or "COMBINED").upper()
    if framework not in VALID_FRAMEWORKS:
        _fail(
            "Input 'framework' must be one of EU_AI_ACT, EU_CRA, or COMBINED (got: "
            + framework
            + ")."
        )

    assertions_raw = _get_input("assertions-json", "{}") or "{}"
    try:
        guardrail_assertions = json.loads(assertions_raw)
    except ValueError as exc:
        _fail("Input 'assertions-json' must be valid JSON (" + str(exc) + ").")
    if not isinstance(guardrail_assertions, dict):
        _fail("Input 'assertions-json' must decode to a JSON object.")

    api_base_url = (_get_input("api-base-url", DEFAULT_API_BASE_URL) or DEFAULT_API_BASE_URL).rstrip("/")
    _validate_api_base_url(api_base_url)

    try:
        artifact_sha256 = compute_file_sha256(artifact_path)
    except OSError as exc:
        _fail("Failed reading artifact file: " + str(exc))

    if sbom_path:
        try:
            sbom_sha256 = compute_file_sha256(sbom_path)
        except OSError as exc:
            _fail("Failed reading SBOM file: " + str(exc))
    else:
        sbom_sha256 = EMPTY_MANIFEST_SHA256

    resolved_name = os.path.basename(os.path.abspath(artifact_path))
    artifact_name = resolved_name or artifact_path

    payload = {
        "artifact_name": artifact_name,
        "artifact_sha256": artifact_sha256,
        "sbom_sha256": sbom_sha256,
        "framework": framework,
        "guardrail_assertions": guardrail_assertions,
    }
    request_body = json.dumps(payload).encode("utf-8")
    attest_url = api_base_url + "/v1/attest"

    request = urllib.request.Request(
        attest_url,
        data=request_body,
        method="POST",
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aethercore-attest-action/1.0",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            status_code = response.getcode()
            raw_response = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        _fail(f"Attestation API returned HTTP {exc.code}: {detail}")
    except urllib.error.URLError as exc:
        _fail("Failed to reach AetherCore API: " + str(exc.reason))
    except OSError as exc:
        _fail("Network error communicating with AetherCore API: " + str(exc))

    if status_code not in (200, 201):
        _fail(f"Unexpected HTTP status from AetherCore API: {status_code}")

    try:
        receipt = json.loads(raw_response)
    except ValueError as exc:
        _fail("Invalid JSON returned by AetherCore API: " + str(exc))
    if not isinstance(receipt, dict):
        _fail("Attestation API response must be a JSON object.")

    verdict = _sanitize_single_line(receipt.get("verdict")).upper()
    if verdict != "PASS":
        _fail("Compliance attestation gate failed with verdict: " + (verdict or "UNKNOWN"))

    raw_clause_verdicts = receipt.get("clause_verdicts")
    if raw_clause_verdicts is not None:
        if not isinstance(raw_clause_verdicts, list):
            _fail("Compliance attestation gate failed: malformed clause_verdicts field.")
        failed_clauses = []
        for item in raw_clause_verdicts:
            if not isinstance(item, dict):
                failed_clauses.append("MALFORMED=UNKNOWN")
                continue
            cid = _sanitize_single_line(item.get("clause_id")) or "UNKNOWN"
            cstatus = (_sanitize_single_line(item.get("status")) or "UNKNOWN").upper()
            if cstatus != "PASS":
                failed_clauses.append(f"{cid}={cstatus}")
        if failed_clauses:
            _fail(
                "Compliance attestation gate failed on regulatory clauses: "
                + ", ".join(failed_clauses)
            )

    attestation_id = _sanitize_single_line(receipt.get("attestation_id"))
    chain_proof_sha256 = _sanitize_single_line(receipt.get("chain_proof_sha256"))
    if not attestation_id or not chain_proof_sha256:
        _fail("Attestation API response missing attestation_id or chain_proof_sha256.")

    verification_url = _sanitize_single_line(receipt.get("verification_url")) or (
        api_base_url + "/v1/verify/" + attestation_id
    )
    dossier_url = _sanitize_single_line(receipt.get("dossier_url")) or (
        verification_url.rstrip("/") + "/dossier.json"
    )
    signing_key_id = _sanitize_single_line(receipt.get("signing_key_id"))
    clause_verdicts = (
        [item for item in raw_clause_verdicts if isinstance(item, dict)]
        if isinstance(raw_clause_verdicts, list)
        else []
    )
    clause_summary = _summarize_clause_verdicts(clause_verdicts)
    issued_at = _sanitize_single_line(receipt.get("issued_at")) or "N/A"
    badge_url = api_base_url + "/badge/" + attestation_id + ".svg"
    badge_markdown = (
        "[![AetherCore Compliance Verified]("
        + badge_url
        + ")]("
        + verification_url
        + ")"
    )

    outputs = {
        "attestation-id": attestation_id,
        "chain-proof-sha256": chain_proof_sha256,
        "verification-url": verification_url,
        "dossier-url": dossier_url,
        "signing-key-id": signing_key_id,
        "badge-markdown": badge_markdown,
    }

    try:
        write_github_outputs(os.environ.get("GITHUB_OUTPUT", "").strip(), outputs)
        append_step_summary(
            os.environ.get("GITHUB_STEP_SUMMARY", "").strip(),
            attestation_id=attestation_id,
            verdict=verdict,
            framework=framework,
            artifact_name=artifact_name,
            artifact_sha256=artifact_sha256,
            sbom_sha256=sbom_sha256,
            chain_proof_sha256=chain_proof_sha256,
            signing_key_id=signing_key_id,
            issued_at=issued_at,
            verification_url=verification_url,
            dossier_url=dossier_url,
            badge_markdown=badge_markdown,
            clause_verdicts=clause_verdicts,
            api_base_url=api_base_url,
        )
    except OSError as exc:
        _fail("Failed writing GitHub Actions output or step summary: " + str(exc))

    sys.stdout.write("AetherCore compliance attestation succeeded.\n")
    sys.stdout.write("attestation-id: " + attestation_id + "\n")
    sys.stdout.write("chain-proof-sha256: " + chain_proof_sha256 + "\n")
    sys.stdout.write("signing-key-id: " + signing_key_id + "\n")
    sys.stdout.write("clause-verdicts: " + clause_summary + "\n")
    sys.stdout.write("verification-url: " + verification_url + "\n")
    sys.stdout.write("dossier-url: " + dossier_url + "\n")
    sys.stdout.write("badge-markdown: " + badge_markdown + "\n")


if __name__ == "__main__":
    main()
