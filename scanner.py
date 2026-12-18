#!/usr/bin/env python3
"""
VexorSec LeakScan v1.0.0 — scanner defensivo
Scanner local de segredos para os SEUS arquivos/repos (ou repos que você tem
autorização para auditar). Nunca imprime o segredo inteiro: só máscara + hash.

Uso:
  python3 scanner.py scan ./meu-projeto
  python3 scanner.py scan ./meu-projeto --html reports/report.html --json reports/report.json
  python3 scanner.py fp <fingerprint>      # marca como falso positivo (piloto automático)
  python3 scanner.py stats
"""
import argparse, hashlib, html, json, math, os, re, sys
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path

__version__ = "1.0.0"
STATE = Path(__file__).with_name(".leakscan-state.json")

# id, nome, regex (grupo 1 = segredo quando existe), prefiltros, contexto obrigatório, severidade base
RULES = [
    ("aws-access-key", "AWS Access Key ID", r"\b(AKIA[0-9A-Z]{16})\b", ["AKIA"], [], 90),
    ("aws-secret", "AWS Secret Access Key", r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]", ["aws"], [], 95),
    ("github-token", "GitHub Token", r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b", ["gh"], [], 95),
    ("github-pat-fine", "GitHub Fine-grained PAT", r"\b(github_pat_[A-Za-z0-9_]{20,255})\b", ["github_pat_"], [], 95),
    ("gitlab-token", "GitLab Token", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", ["glpat-"], [], 90),
    ("slack-token", "Slack Token", r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b", ["xox"], [], 85),
    ("slack-webhook", "Slack Webhook", r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_/]+)", ["hooks.slack.com"], [], 70),
    ("discord-webhook", "Discord Webhook", r"(https://discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+)", ["discord"], [], 70),
    ("telegram-bot", "Telegram Bot Token", r"\b(\d{8,10}:[A-Za-z0-9_\-]{35})\b", [":"], ["telegram", "bot"], 85),
    ("openai-key", "OpenAI API Key", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b", ["sk-"], [], 90),
    ("anthropic-key", "Anthropic API Key", r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b", ["sk-ant-"], [], 90),
    ("google-api", "Google API Key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", ["AIza"], [], 80),
    ("stripe-live", "Stripe Live Secret", r"\b(sk_live_[A-Za-z0-9]{16,})\b", ["sk_live_"], [], 98),
    ("stripe-test", "Stripe Test Secret", r"\b(sk_test_[A-Za-z0-9]{16,})\b", ["sk_test_"], [], 40),
    ("private-key", "Private Key (PEM)", r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)", ["PRIVATE KEY"], [], 98),
    ("jwt", "JWT", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", ["eyJ"], [], 60),
    ("db-url-pass", "Database URL com senha", r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:'\"/]+:[^\s@'\"/]+@[^\s'\"]+)", ["://"], [], 95),
    ("url-basic-auth", "URL com credenciais", r"\b(https?://[^\s:'\"/]+:[^\s@'\"/]+@[^\s'\"]+)", ["://"], [], 75),
    ("auth-header", "Authorization Header", r"(?i)authorization\s*[:=]\s*['\"]?(?:bearer|basic)\s+([A-Za-z0-9._\-+/=]{16,})", ["authorization"], [], 80),
    ("env-secret-var", ".env variável sensível", r"(?m)^\s*[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['\"]?([^\s'\"]{8,})", ["="], [], 75),
    ("generic-password", "Generic password assignment", r"(?i)(?:password|passwd|pwd|senha)\s*[:=]\s*['\"]([^'\"]{6,})['\"]", ["pass", "pwd", "senha"], [], 65),
    ("generic-api-key", "Generic API key / secret assignment", r"(?i)(?:api[_-]?key|secret|token|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9._\-+/=]{16,})['\"]", ["key", "secret", "token"], [], 70),
    ("wordpress-db-pass", "WordPress DB password", r"(?i)define\s*\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"]([^'\"]+)['\"]", ["DB_PASSWORD"], [], 90),
    ("azure-conn", "Azure Connection String", r"(DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,})", ["AccountKey"], [], 95),
    ("gcp-service-account", "GCP Service Account JSON", r"(\"type\"\s*:\s*\"service_account\")", ["service_account"], ["private_key"], 90),
    ("npm-token", "npm Token", r"\b(npm_[A-Za-z0-9]{36})\b", ["npm_"], [], 85),
    ("pypi-token", "PyPI Token", r"\b(pypi-[A-Za-z0-9_\-]{20,})\b", ["pypi-"], [], 85),
    ("sendgrid", "SendGrid API Key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", ["SG."], [], 90),
    ("twilio", "Twilio API Key", r"\b(SK[0-9a-f]{32})\b", ["SK"], ["twilio"], 80),
    ("mailgun", "Mailgun API Key", r"\b(key-[0-9a-z]{32})\b", ["key-"], ["mailgun"], 80),
    ("heroku-key", "Heroku API Key", r"(?i)heroku.{0,30}['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]", ["heroku"], [], 80),
    ("basic-auth-env", "Senha em config (compose/yaml)", r"(?im)^\s*(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD)\s*[:=]\s*['\"]?([^\s'\"]{4,})", ["PASSWORD"], [], 85),
    ("digitalocean-token", "DigitalOcean Token", r"\b(dop_v1_[a-f0-9]{64})\b", ["dop_v1_"], [], 90),
    ("linear-api-key", "Linear API Key", r"\b(lin_api_[A-Za-z0-9]{40})\b", ["lin_api_"], [], 85),
    ("notion-token", "Notion Integration Token", r"\b((?:secret_|ntn_)[A-Za-z0-9]{40,})\b", ["secret_", "ntn_"], ["notion"], 85),
    ("airtable-token", "Airtable Personal Access Token", r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b", ["pat"], ["airtable"], 85),
    ("shopify-token", "Shopify Access Token", r"\b(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})\b", ["shp"], [], 90),
    ("square-token", "Square Access Token", r"\b(EAAA[A-Za-z0-9_\-]{60,})\b", ["EAAA"], ["square"], 90),
    ("mercadopago-token", "Mercado Pago Access Token", r"\b(APP_USR-\d{13,}-\d{6}-[A-Za-z0-9]{32}-\d+)\b", ["APP_USR-"], [], 95),
    ("resend-key", "Resend API Key", r"\b(re_[A-Za-z0-9_]{32,})\b", ["re_"], ["resend"], 85),
    ("groq-key", "Groq API Key", r"\b(gsk_[A-Za-z0-9]{52})\b", ["gsk_"], [], 90),
    ("huggingface-token", "Hugging Face Token", r"\b(hf_[A-Za-z0-9]{34,})\b", ["hf_"], [], 85),
    ("replicate-token", "Replicate API Token", r"\b(r8_[A-Za-z0-9]{37,})\b", ["r8_"], [], 85),
    ("doppler-token", "Doppler Token", r"\b(dp\.(?:pt|st|sa|scim|audit)\.[A-Za-z0-9]{40,})\b", ["dp."], [], 90),
    ("vault-token", "HashiCorp Vault Token", r"\b(hvs\.[A-Za-z0-9_\-]{24,})\b", ["hvs."], [], 95),
    ("dockerhub-token", "Docker Hub Access Token", r"\b(dckr_pat_[A-Za-z0-9_\-]{20,})\b", ["dckr_pat_"], [], 85),
    ("sentry-token", "Sentry Auth Token", r"\b(sntrys_eyJ[A-Za-z0-9_\-\.]{40,})\b", ["sntrys_"], [], 85),
    ("grafana-token", "Grafana Service Account Token", r"\b(glsa_[A-Za-z0-9_\-]{32,})\b", ["glsa_"], [], 85),
    ("postman-key", "Postman API Key", r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b", ["PMAK-"], [], 85),
    ("mapbox-secret", "Mapbox Secret Token", r"\b(sk\.eyJ[A-Za-z0-9_\-\.]{40,})\b", ["sk.eyJ"], [], 85),
    ("cloudflare-token", "Cloudflare API Token", r"(?i)cloudflare.{0,40}['\"]([A-Za-z0-9_\-]{40})['\"]", ["cloudflare"], [], 90),
    ("vercel-token", "Vercel Token", r"(?i)vercel.{0,40}['\"]([A-Za-z0-9_\-]{24,})['\"]", ["vercel"], [], 85),
    ("supabase-service-role", "Supabase Service Role Key", r"(?i)supabase.{0,60}service[_-]?role.{0,40}['\"](eyJ[A-Za-z0-9_\-\.]{40,})['\"]", ["supabase"], [], 98),
    ("facebook-token", "Facebook Access Token", r"\b(EAACEdEose0cBA[A-Za-z0-9]{50,})\b", ["EAACEdEose0cBA"], [], 85),
    ("age-secret-key", "age Secret Key", r"\b(AGE-SECRET-KEY-1[A-Z0-9]{58})\b", ["AGE-SECRET-KEY-"], [], 98),
    ("ssh-passphrase-config", "Senha SSH em config", r"(?i)(?:ssh[_-]?password|sshpass\s+-p)\s*[:=]?\s*['\"]?([^\s'\"]{6,})", ["ssh"], [], 80),
]

PLACEHOLDER_WORDS = ["example", "exemplo", "changeme", "your_", "your-", "xxx", "placeholder",
                     "dummy", "fake", "sample", "test123", "password123", "123456", "localhost",
                     "redacted", "<", "${", "process.env", "os.environ", "getenv"]
TEST_PATH_HINTS = ["test", "spec", "fixture", "mock", "sample", "example", "docs", ".md"]
CRITICAL_PATH_HINTS = [".env", "prod", "production", "config", "credentials", "secret", "deploy", "docker-compose"]
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".mp4", ".ico", ".woff", ".woff2", ".lock"}
MAX_BYTES = 2_000_000
CONTEXT_BYTES = 200  # janela de contexto antes/depois do match (o "N bytes" do post)

def entropy(s: str) -> float:
    if not s: return 0.0
    counts = Counter(s)
    return -sum((c/len(s)) * math.log2(c/len(s)) for c in counts.values())

def mask(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8: return secret[:2] + "•••"
    return f"{secret[:4]}••••{secret[-2:]} ({len(secret)} chars)"

def fingerprint(rule_id: str, secret: str) -> str:
    return hashlib.sha256(f"{rule_id}:{secret}".encode()).hexdigest()[:16]

def default_state():
    return {"false_positives": [], "validated": [], "rule_fp": {}, "rule_total": {}, "fp_words": {}}

def load_state(path=None):
    path = Path(path) if path else STATE
    if path.exists():
        try:
            state = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return default_state()
        return {**default_state(), **state}
    return default_state()

def save_state(state, path=None):
    path = Path(path) if path else STATE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2))

@dataclass
class Finding:
    rule: str; name: str; file: str; line: int; masked: str; fingerprint: str
    severity: int; confidence: int; reasons: list; context_words: list; status: str = "to_review"

def score(rule_sev, path: str, secret: str, context: str, state, rule_id):
    conf = rule_sev
    reasons = []
    low_path, low_ctx, low_secret = path.lower(), context.lower(), secret.lower()
    if any(h in low_path for h in CRITICAL_PATH_HINTS):
        conf += 8; reasons.append("arquivo crítico (.env/config/prod)")
    if any(h in low_path for h in TEST_PATH_HINTS):
        conf -= 25; reasons.append("parece teste/docs/exemplo")
    if any(w in low_secret or w in low_ctx for w in PLACEHOLDER_WORDS):
        conf -= 35; reasons.append("placeholder/exemplo detectado")
    ent = entropy(secret)
    if ent >= 4.0:
        conf += 8; reasons.append(f"alta entropia ({ent:.1f})")
    elif ent < 2.5:
        conf -= 15; reasons.append(f"baixa entropia ({ent:.1f})")
    # piloto automático: palavras que costumam acompanhar seus falsos positivos
    fp_words = state.get("fp_words", {})
    hits = [w for w in re.findall(r"[a-z_]{4,}", low_ctx) if fp_words.get(w, 0) >= 2]
    if hits:
        conf -= min(30, 10 * len(set(hits)))
        reasons.append(f"piloto automático: contexto parecido com FP anterior ({', '.join(sorted(set(hits))[:3])})")
    # taxa histórica de FP da regra
    total = state.get("rule_total", {}).get(rule_id, 0)
    fps = state.get("rule_fp", {}).get(rule_id, 0)
    if total >= 5 and fps / total > 0.5:
        conf -= 15; reasons.append(f"regra com {fps}/{total} FPs históricos")
    return max(1, min(99, conf)), reasons

def scan(root: Path, state=None):
    root = Path(root).expanduser().resolve()
    state = state if state is not None else load_state()
    fp_set, val_set = set(state["false_positives"]), set(state["validated"])
    findings, files_scanned = [], 0
    compiled = [(r, re.compile(r[2])) for r in RULES]
    walk = [(str(root.parent), [], [root.name])] if root.is_file() else os.walk(root)
    for dirpath, dirnames, filenames in walk:
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if p.suffix.lower() in SKIP_EXT or size > MAX_BYTES:
                continue
            try:
                text = p.read_text(errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            low = text.lower()
            for (rule_id, name, _rx, prefilters, required_ctx, sev), rx in compiled:
                # pré-filtro por string fixa: só roda a regex se a string existir
                if prefilters and not any(pf.lower() in low for pf in prefilters):
                    continue
                for m in rx.finditer(text):
                    secret = m.group(1) if m.groups() else m.group(0)
                    if not secret or len(secret) < 4:
                        continue
                    if any(x in secret for x in ("os.environ", "process.env", "${", "getenv")):
                        continue  # referência a variável, não segredo
                    start, end = m.span()
                    context = text[max(0, start - CONTEXT_BYTES): end + CONTEXT_BYTES]
                    if required_ctx and not any(c.lower() in context.lower() for c in required_ctx):
                        continue
                    fp = fingerprint(rule_id, secret)
                    conf, reasons = score(sev, str(p), secret, context, state, rule_id)
                    status = "false_positive" if fp in fp_set else ("validated" if fp in val_set else "to_review")
                    findings.append(Finding(
                        rule=rule_id, name=name, file=str(p.relative_to(root)) if p.is_relative_to(root) else str(p),
                        line=text.count("\n", 0, start) + 1, masked=mask(secret), fingerprint=fp,
                        severity=sev, confidence=conf, reasons=reasons,
                        context_words=sorted(set(re.findall(r"[a-z_]{4,}", context.lower())))[:20],
                        status=status))
    # correlação: mesmo segredo em vários lugares = mais crítico
    by_fp = Counter(f.fingerprint for f in findings)
    for f in findings:
        if by_fp[f.fingerprint] > 1:
            f.confidence = min(99, f.confidence + 5)
            f.reasons.append(f"mesmo segredo em {by_fp[f.fingerprint]} lugares")
    # dedupe: mesmo segredo na mesma linha = 1 achado (a regra mais específica)
    specificity = {r[0]: max((len(pf) for pf in r[3]), default=0) for r in RULES}
    best = {}
    for f in findings:
        k = (f.file, f.line, f.masked)
        rank = (f.severity, specificity.get(f.rule, 0))
        if k not in best or rank > (best[k].severity, specificity.get(best[k].rule, 0)):
            best[k] = f
    findings = list(best.values())
    findings.sort(key=lambda f: -f.confidence)
    return findings, files_scanned, state

def label(conf):
    return "CRITICAL" if conf >= 85 else "HIGH" if conf >= 65 else "MEDIUM" if conf >= 40 else "LOW"

def write_html(findings, files_scanned, out: Path):
    rows = "".join(
        f"<tr><td><span class='sev {label(f.confidence).lower()}'>{label(f.confidence)}</span></td>"
        f"<td>{f.confidence}% likely real</td><td>{html.escape(f.name)}</td>"
        f"<td><code>{html.escape(f.file)}:{f.line}</code></td><td><code>{html.escape(f.masked)}</code></td>"
        f"<td>{html.escape('; '.join(f.reasons) or '—')}</td><td>{f.status}</td></tr>"
        for f in findings) or "<tr><td colspan='7'>Nenhum achado 🎉</td></tr>"
    by_rule = Counter(f.name for f in findings)
    summary = " · ".join(f"{k}: {v}" for k, v in by_rule.most_common()) or "limpo"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f"""<!doctype html><meta charset=utf-8><title>VexorSec LeakScan</title>
<style>body{{background:#0b0e14;color:#e6e6e6;font-family:system-ui;margin:24px}}
h1 span{{color:#ff2e88}}table{{border-collapse:collapse;width:100%;font-size:14px}}
td,th{{border-bottom:1px solid #222;padding:8px;text-align:left}}code{{color:#7ee787}}
.sev{{padding:2px 8px;border-radius:4px;font-weight:700;font-size:11px}}
.critical{{background:#ff2e88;color:#fff}}.high{{background:#ff7b00;color:#fff}}
.medium{{background:#e3b341;color:#000}}.low{{background:#30363d}}</style>
<h1>LEAK<span>SCAN</span> · VexorSec</h1>
<p>{files_scanned} arquivos · {len(findings)} achados · {html.escape(summary)}</p>
<p>Segredos sempre mascarados. Marque FP com: <code>python3 scanner.py fp &lt;fingerprint&gt;</code></p>
<table><tr><th>Sev</th><th>Confiança</th><th>Regra</th><th>Onde</th><th>Segredo (mascarado)</th><th>Por quê</th><th>Status</th></tr>{rows}</table>""")

def main():
    ap = argparse.ArgumentParser(prog="leakscan", description="VexorSec LeakScan (defensivo, local)")
    ap.add_argument("--version", action="version", version=f"VexorSec LeakScan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("path"); s.add_argument("--html"); s.add_argument("--json"); s.add_argument("--min-confidence", type=int, default=0, help="mostra só achados com confiança >= N (0-100)"); s.add_argument("--fail-on-findings", action="store_true", help="sai com código 2 se houver achado (útil em CI)")
    f = sub.add_parser("fp"); f.add_argument("fingerprint")
    v = sub.add_parser("validate"); v.add_argument("fingerprint")
    sub.add_parser("stats")
    args = ap.parse_args()
    state = load_state()

    if args.cmd in ("fp", "validate"):
        key = "false_positives" if args.cmd == "fp" else "validated"
        if args.fingerprint not in state[key]:
            state[key].append(args.fingerprint)
        save_state(state)
        print(f"OK: {args.fingerprint} marcado como {key}. Próximos scans já aprendem com isso.")
        return
    if args.cmd == "stats":
        print(json.dumps(state, indent=2)); return

    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        ap.error(f"caminho não encontrado: {root}")
    findings, files_scanned, state = scan(root)
    findings = [f for f in findings if f.confidence >= args.min_confidence]
    # aprende: palavras de contexto dos FPs conhecidos alimentam o piloto automático
    for f in findings:
        state["rule_total"][f.rule] = state["rule_total"].get(f.rule, 0) + 1
        if f.status == "false_positive":
            state["rule_fp"][f.rule] = state["rule_fp"].get(f.rule, 0) + 1
            for w in f.context_words:
                state["fp_words"][w] = state["fp_words"].get(w, 0) + 1
    save_state(state)

    print(f"\n🔎 {files_scanned} arquivos · {len(findings)} achados em {root}\n")
    for f in findings:
        print(f"[{label(f.confidence):8}] {f.confidence:2}% likely real · {f.name}")
        print(f"           {f.file}:{f.line} · {f.masked} · fp={f.fingerprint} · {f.status}")
        if f.reasons: print(f"           ↳ {'; '.join(f.reasons)}")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps([asdict(f) for f in findings], indent=2))
        print(f"\nJSON: {args.json}")
    if args.html:
        write_html(findings, files_scanned, Path(args.html))
        print(f"HTML: {args.html}")
    if args.fail_on_findings and findings:
        raise SystemExit(2)

if __name__ == "__main__":
    main()
