"""Zero-dependency mock HTTP server tests for aethercore-ops/attest-action."""

import ast
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT_PATH = REPO_ROOT / "entrypoint.py"


class _MockAttestServer:
    """Thread-safe local mock HTTP server simulating POST /v1/attest."""

    def __init__(self, *, status_code: int = 201, response_body: dict | None = None) -> None:
        self.status_code = status_code
        self.response_body = response_body
        self.captured_requests: list[dict] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                parsed = json.loads(raw_body.decode("utf-8"))
                parent.captured_requests.append(
                    {
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "content_type": self.headers.get("Content-Type"),
                        "body": parsed,
                    }
                )
                body = (
                    parent.response_body
                    if parent.response_body is not None
                    else {
                        "attestation_id": "att_0123456789abcdef01234567",
                        "chain_proof_sha256": "c" * 64,
                        "verdict": "PASS",
                        "issued_at": "2026-11-30T00:00:00Z",
                        "verification_url": "https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567",
                        "dossier_url": "https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567/dossier.json",
                        "signing_key_id": "a1b2c3d4e5f60718",
                        "ed25519_signature_b64": "dGVzdC1zaWduYXR1cmU=",
                        "clause_verdicts": [
                            {
                                "clause_id": "EU-AI-ACT-ART-11",
                                "article": "Article 11",
                                "title": "Technical Documentation & SBOM Hash",
                                "status": "PASS",
                                "evidence_basis": "Artifact & SBOM SHA-256 bound | `verified`.",
                            },
                            {
                                "clause_id": "EU-CRA-ANNEX-I-PART-I",
                                "article": "Annex I, Part I",
                                "title": "Secure-by-Design & Zero Known Critical Vulnerabilities",
                                "status": "PASS",
                                "evidence_basis": "Zero known critical vulnerabilities (critical_vulnerabilities=0).",
                            },
                        ],
                    }
                )
                payload_bytes = json.dumps(body).encode("utf-8")
                self.send_response(parent.status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload_bytes)))
                self.end_headers()
                self.wfile.write(payload_bytes)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MockAttestServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def _parse_github_output(output_file: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in output_file.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


class AttestActionEntrypointTests(unittest.TestCase):
    """Verify stdlib-only compliance, outputs, step summary rendering, and fail-closed checks."""

    def test_entrypoint_uses_stdlib_imports_only(self) -> None:
        source = ENTRYPOINT_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        allowed = {"hashlib", "json", "os", "sys", "urllib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif isinstance(node, ast.ImportFrom):
                self.assertIsNotNone(node.module)
                self.assertIn(node.module.split(".")[0], allowed)

    def test_successful_attestation_exports_dossier_kid_and_clause_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _MockAttestServer() as server:
            tmp = Path(tmpdir)
            artifact = tmp / "release-model.tar.gz"
            artifact_bytes = b"model-weights-and-manifest-v2.0"
            artifact.write_bytes(artifact_bytes)

            sbom = tmp / "sbom.cdx.json"
            sbom_bytes = b'{"bomFormat":"CycloneDX","specVersion":"1.6"}'
            sbom.write_bytes(sbom_bytes)

            gh_output = tmp / "github_output.txt"
            gh_summary = tmp / "github_summary.md"

            env = os.environ.copy()
            env.update(
                {
                    "INPUT_API_KEY": "ac_live_mock_action_key_1234567890",
                    "INPUT_ARTIFACT_PATH": str(artifact),
                    "INPUT_SBOM_PATH": str(sbom),
                    "INPUT_FRAMEWORK": "COMBINED",
                    "INPUT_ASSERTIONS_JSON": '{"critical_vulnerabilities":0,"pii_redacted":true}',
                    "INPUT_API_BASE_URL": server.base_url,
                    "GITHUB_OUTPUT": str(gh_output),
                    "GITHUB_STEP_SUMMARY": str(gh_summary),
                }
            )

            proc = subprocess.run(
                [sys.executable, str(ENTRYPOINT_PATH)],
                env=env,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(len(server.captured_requests), 1)
            req = server.captured_requests[0]
            self.assertEqual(req["path"], "/v1/attest")
            self.assertEqual(req["authorization"], "Bearer ac_live_mock_action_key_1234567890")
            self.assertEqual(
                req["body"]["artifact_sha256"],
                hashlib.sha256(artifact_bytes).hexdigest(),
            )
            self.assertEqual(
                req["body"]["sbom_sha256"],
                hashlib.sha256(sbom_bytes).hexdigest(),
            )
            self.assertEqual(req["body"]["framework"], "COMBINED")
            self.assertEqual(
                req["body"]["guardrail_assertions"],
                {"critical_vulnerabilities": 0, "pii_redacted": True},
            )

            outputs = _parse_github_output(gh_output)
            self.assertEqual(outputs["attestation-id"], "att_0123456789abcdef01234567")
            self.assertEqual(outputs["chain-proof-sha256"], "c" * 64)
            self.assertEqual(
                outputs["verification-url"],
                "https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567",
            )
            self.assertEqual(
                outputs["dossier-url"],
                "https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567/dossier.json",
            )
            self.assertEqual(outputs["signing-key-id"], "a1b2c3d4e5f60718")
            self.assertIn("/badge/att_0123456789abcdef01234567.svg", outputs["badge-markdown"])

            summary = gh_summary.read_text(encoding="utf-8")
            self.assertIn("### AetherCore Compliance Attestation Receipt", summary)
            self.assertIn("`a1b2c3d4e5f60718`", summary)
            self.assertIn("/.well-known/jwks.json", summary)
            self.assertIn("/.well-known/aethercore-pubkey.pem", summary)
            self.assertIn(
                "[Download Auditor Dossier](https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567/dossier.json)",
                summary,
            )
            self.assertIn("#### Deterministic Regulatory Clause Verdicts", summary)
            self.assertIn("| `EU-AI-ACT-ART-11` | Article 11 |", summary)
            self.assertIn("| `EU-CRA-ANNEX-I-PART-I` | Annex I, Part I |", summary)
            self.assertIn("Artifact & SBOM SHA-256 bound \\| 'verified'.", summary)

            self.assertIn("signing-key-id: a1b2c3d4e5f60718", proc.stdout)
            self.assertIn(
                "dossier-url: https://aethercore-api.com/v1/verify/att_0123456789abcdef01234567/dossier.json",
                proc.stdout,
            )
            self.assertIn(
                "clause-verdicts: 2/2 PASS (EU-AI-ACT-ART-11=PASS, EU-CRA-ANNEX-I-PART-I=PASS)",
                proc.stdout,
            )

    def test_dossier_url_fallback_and_fail_closed_behavior(self) -> None:
        fallback_receipt = {
            "attestation_id": "att_fedcba9876543210fedcba98",
            "chain_proof_sha256": "d" * 64,
            "verdict": "PASS",
            "issued_at": "2026-11-30T00:00:00Z",
            "signing_key_id": "1122334455667788",
        }
        with tempfile.TemporaryDirectory() as tmpdir, _MockAttestServer(
            response_body=fallback_receipt
        ) as server:
            tmp = Path(tmpdir)
            artifact = tmp / "service.bin"
            artifact.write_bytes(b"binary-bytes")
            gh_output = tmp / "github_output.txt"
            gh_summary = tmp / "github_summary.md"

            env = os.environ.copy()
            env.update(
                {
                    "INPUT_API_KEY": "ac_live_fallback_key",
                    "INPUT_ARTIFACT_PATH": str(artifact),
                    "INPUT_API_BASE_URL": server.base_url,
                    "GITHUB_OUTPUT": str(gh_output),
                    "GITHUB_STEP_SUMMARY": str(gh_summary),
                }
            )
            proc = subprocess.run(
                [sys.executable, str(ENTRYPOINT_PATH)],
                env=env,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            outputs = _parse_github_output(gh_output)
            self.assertEqual(
                outputs["dossier-url"],
                f"{server.base_url}/v1/verify/att_fedcba9876543210fedcba98/dossier.json",
            )
            self.assertEqual(outputs["signing-key-id"], "1122334455667788")

        # Non-PASS verdict and HTTP 401 must fail closed (exit 1)
        for status_code, body in (
            (401, {"detail": "Unauthorized"}),
            (
                201,
                {
                    "attestation_id": "att_000000000000000000000000",
                    "chain_proof_sha256": "e" * 64,
                    "verdict": "FAIL",
                },
            ),
        ):
            with tempfile.TemporaryDirectory() as tmpdir, _MockAttestServer(
                status_code=status_code,
                response_body=body,
            ) as server:
                tmp = Path(tmpdir)
                artifact = tmp / "service.bin"
                artifact.write_bytes(b"binary-bytes")
                env = os.environ.copy()
                env.update(
                    {
                        "INPUT_API_KEY": "ac_live_fail_closed_key",
                        "INPUT_ARTIFACT_PATH": str(artifact),
                        "INPUT_API_BASE_URL": server.base_url,
                    }
                )
                proc = subprocess.run(
                    [sys.executable, str(ENTRYPOINT_PATH)],
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 1)

    def test_rejects_non_localhost_http_and_any_failed_clause(self) -> None:
        # 1. Plaintext http:// for non-localhost hosts MUST fail closed before any network call
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact = Path(tmpdir) / "service.bin"
            artifact.write_bytes(b"binary-bytes")
            for insecure_url in ("http://aethercore-api.com", "http://evil.example.com:8080"):
                env = os.environ.copy()
                env.update(
                    {
                        "INPUT_API_KEY": "ac_live_https_enforced_key",
                        "INPUT_ARTIFACT_PATH": str(artifact),
                        "INPUT_API_BASE_URL": insecure_url,
                    }
                )
                proc = subprocess.run(
                    [sys.executable, str(ENTRYPOINT_PATH)],
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("https://", proc.stderr.lower())

        # 2. Even if top-level verdict were PASS, ANY non-PASS clause_verdict MUST fail closed
        failed_clause_receipt = {
            "attestation_id": "att_111111111111111111111111",
            "chain_proof_sha256": "f" * 64,
            "verdict": "PASS",
            "issued_at": "2026-11-30T00:00:00Z",
            "clause_verdicts": [
                {"clause_id": "EU-AI-ACT-ART-11", "status": "PASS"},
                {"clause_id": "EU-CRA-ANNEX-I-PART-I", "status": "FAIL"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir, _MockAttestServer(
            response_body=failed_clause_receipt
        ) as server:
            artifact = Path(tmpdir) / "service.bin"
            artifact.write_bytes(b"binary-bytes")
            env = os.environ.copy()
            env.update(
                {
                    "INPUT_API_KEY": "ac_live_clause_fail_key",
                    "INPUT_ARTIFACT_PATH": str(artifact),
                    "INPUT_API_BASE_URL": server.base_url,
                }
            )
            proc = subprocess.run(
                [sys.executable, str(ENTRYPOINT_PATH)],
                env=env,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("EU-CRA-ANNEX-I-PART-I=FAIL", proc.stderr)

        # 3. Verify action.yml portable Python lookup and README live sample badge ID
        action_yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("PYTHON_BIN=$(command -v python3 || command -v python)", action_yml)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("att_sample_eu_ai_cra_2026.svg", readme)


if __name__ == "__main__":
    unittest.main()
