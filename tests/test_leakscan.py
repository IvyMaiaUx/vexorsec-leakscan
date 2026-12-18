"""Testes do VexorSec LeakScan.

Os valores com formato de credencial são montados por concatenação em tempo
de execução, de propósito: nenhum segredo plausível fica escrito neste
arquivo, para não disparar scanners de terceiros no repositório.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import scanner  # noqa: E402


def fake(prefix, body="Ab3dEf6h", total=40):
    """Monta um valor fictício com o formato pedido, sem escrevê-lo inteiro."""
    filler = (body * ((total // len(body)) + 1))[: max(0, total - len(prefix))]
    return prefix + filler


# Um exemplo fictício por regra principal (montado, nunca literal).
CASES = {
    "aws-access-key": "AKIA" + "IOSFODNN7EXAMPLE"[:16].replace("EXAMPLE", "ZZZZZZZ"),
    "github-token": fake("ghp_", total=40),
    "github-pat-fine": fake("github_pat_", total=50),
    "gitlab-token": fake("glpat-", total=30),
    "slack-token": "xoxb-" + "123456789012-abcdefghijkl",
    "openai-key": fake("sk-proj-", total=48),
    "anthropic-key": fake("sk-ant-", total=48),
    "google-api": fake("AIza", total=39),
    "stripe-live": fake("sk_" + "live_", total=32),
    "npm-token": fake("npm_", total=40),
    "sendgrid": "SG." + "A" * 22 + "." + "B" * 43,
    "groq-key": fake("gsk_", total=56),
    "huggingface-token": fake("hf_", total=38),
    "replicate-token": fake("r8_", total=40),
    "dockerhub-token": fake("dckr_pat_", total=36),
    "shopify-token": "shpat_" + "a1b2c3d4" * 4,
    "digitalocean-token": "dop_v1_" + "a1b2c3d4" * 8,
    "linear-api-key": fake("lin_api_", total=48),
    "vault-token": fake("hvs.", total=32),
    "postman-key": "PMAK-" + "a" * 24 + "-" + "b" * 34,
    "grafana-token": fake("glsa_", total=40),
    "age-secret-key": "AGE-SECRET-KEY-1" + "Q" * 58,
    "private-key": "-----BEGIN " + "PRIVATE KEY-----",
    "db-url-pass": "postgres://usuario:" + "SenhaFicticia123" + "@db.interno:5432/app",
}


class LeakScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = scanner.default_state()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def scan(self):
        findings, files, _ = scanner.scan(self.root, state=self.state)
        return findings, files

    def test_regras_principais_detectam(self):
        for rule_id, value in CASES.items():
            with self.subTest(rule=rule_id):
                self.write("alvo.txt", f"valor = {value}\n")
                findings, _ = self.scan()
                self.assertIn(rule_id, [f.rule for f in findings])

    def test_segredo_inteiro_nunca_aparece(self):
        secret = CASES["stripe-live"]
        self.write("config.py", f'key = "{secret}"\n')
        findings, files = self.scan()
        self.assertTrue(findings)
        blob = json.dumps([asdict(f) for f in findings])
        self.assertNotIn(secret, blob)
        html_path = self.root / "report.html"
        scanner.write_html(findings, files, html_path)
        self.assertNotIn(secret, html_path.read_text())
        for finding in findings:
            self.assertIn("••••", finding.masked)

    def test_placeholder_rebaixa_confianca(self):
        self.write("prod/config.py", f'key = "{CASES["stripe-live"]}"\n')
        real, _ = self.scan()
        self.write("prod/config.py", 'STRIPE_SECRET_KEY = "EXAMPLE_NOT_A_REAL_KEY"\n')
        placeholder, _ = self.scan()
        self.assertTrue(real and placeholder)
        self.assertLess(max(f.confidence for f in placeholder),
                        max(f.confidence for f in real))

    def test_dedupe_mesmo_segredo_mesma_linha(self):
        secret = CASES["github-token"]
        self.write("app.py", f'GITHUB_TOKEN = "{secret}"\n')
        findings, _ = self.scan()
        same_line = [f for f in findings if f.file == "app.py" and f.line == 1]
        self.assertEqual(len(same_line), 1)

    def test_fp_e_validate_mudam_status(self):
        secret = CASES["github-token"]
        self.write("app.py", f'token = "{secret}"\n')
        findings, _ = self.scan()
        fp = findings[0].fingerprint
        self.state["false_positives"].append(fp)
        findings, _ = self.scan()
        self.assertEqual(findings[0].status, "false_positive")
        self.state["false_positives"].clear()
        self.state["validated"].append(fp)
        findings, _ = self.scan()
        self.assertEqual(findings[0].status, "validated")

    def test_relatorios_html_e_json(self):
        self.write("app.py", f'token = "{CASES["github-token"]}"\n')
        findings, files = self.scan()
        html_path = self.root / "out" / "report.html"
        scanner.write_html(findings, files, html_path)
        html = html_path.read_text()
        self.assertIn("LEAK", html)
        self.assertIn("GitHub Token", html)
        payload = json.loads(json.dumps([asdict(f) for f in findings]))
        self.assertEqual(payload[0]["rule"], "github-token")
        self.assertNotIn(CASES["github-token"], json.dumps(payload))

    def test_referencia_a_variavel_de_ambiente_nao_alerta(self):
        self.write("app.py", 'import os\napi_key = os.environ.get("API_KEY")\n')
        findings, _ = self.scan()
        self.assertEqual(findings, [])

    def test_arquivo_unico_e_versao(self):
        path = self.write("solto.py", f'token = "{CASES["github-token"]}"\n')
        findings, files, _ = scanner.scan(path, state=self.state)
        self.assertEqual(files, 1)
        self.assertTrue(findings)
        self.assertEqual(scanner.__version__, "1.0.0")

    def test_sources_recusa_sem_flag_de_autorizacao(self):
        targets = self.write("targets.txt", f"{self.root}\n")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "sources.py"), str(targets)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--i-have-authorization", proc.stderr + proc.stdout)

    def test_cli_version(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scanner.py"), "--version"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1.0.0", proc.stdout)

    def test_contagem_de_regras(self):
        ids = [rule[0] for rule in scanner.RULES]
        self.assertEqual(len(ids), len(set(ids)), "ids de regra duplicados")
        self.assertGreaterEqual(len(ids), 50)


if __name__ == "__main__":
    unittest.main()
