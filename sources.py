#!/usr/bin/env python3
"""
Fontes externas do VexorSec LeakScan.

Varre alvos que VOCÊ aponta e tem autorização para auditar:
seus repos, sua org, cliente com permissão, bug bounty com escopo.

targets.txt — um alvo por linha:
  https://github.com/voce/seu-repo.git
  https://github.com/sua-org/outro-repo.git
  /caminho/local/de/um/projeto

Uso:
  python3 sources.py targets.txt --html reports/report.html --json reports/report.json
  # agendamento (cron): rode a cada N horas apontando pro mesmo targets.txt
  # 0 */6 * * * cd ~/vexorsec-leakscan && python3 sources.py targets.txt --html reports/report.html
"""
import argparse, json, shutil, subprocess, tempfile
from dataclasses import asdict
from pathlib import Path
from scanner import scan, write_html, label, __version__

def fetch(target: str, tmp: Path, index: int = 0) -> Path:
    if target.startswith(("https://", "git@")):
        name = target.rstrip("/").replace(":", "/").split("/")[-1].removesuffix(".git") or "repo"
        dest = tmp / f"{index}-{name}"
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", target, str(dest)],
                       check=True, timeout=300)
        return dest
    return Path(target).expanduser()

def main():
    ap = argparse.ArgumentParser(prog="leakscan-sources", description="LeakScan em alvos autorizados")
    ap.add_argument("--version", action="version", version=f"VexorSec LeakScan {__version__}")
    ap.add_argument("targets")
    ap.add_argument("--html"); ap.add_argument("--json")
    ap.add_argument("--i-have-authorization", action="store_true",
                    help="confirma que os alvos são seus ou têm escopo autorizado")
    args = ap.parse_args()
    if not args.i_have_authorization:
        raise SystemExit("Confirme o escopo com --i-have-authorization "
                         "(alvos seus, de cliente que autorizou, ou bug bounty com escopo).")
    targets_path = Path(args.targets).expanduser()
    if not targets_path.is_file():
        ap.error(f"arquivo de alvos não encontrado: {targets_path}")
    targets = [l.strip() for l in targets_path.read_text().splitlines()
               if l.strip() and not l.startswith("#")]
    all_findings, total_files = [], 0
    with tempfile.TemporaryDirectory() as td:
        for index, target in enumerate(targets):
            print(f"→ {target}")
            try:
                path = fetch(target, Path(td), index)
                findings, files, _ = scan(path.resolve())
            except Exception as e:
                print(f"  falhou: {e}"); continue
            for f in findings:
                f.file = f"{target} :: {f.file}"
            all_findings += findings; total_files += files
            print(f"  {files} arquivos · {len(findings)} achados")
    all_findings.sort(key=lambda f: -f.confidence)
    print(f"\n🔎 TOTAL: {total_files} arquivos · {len(all_findings)} achados")
    for f in all_findings[:30]:
        print(f"[{label(f.confidence):8}] {f.confidence}% · {f.name} · {f.file}:{f.line} · {f.masked}")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps([asdict(f) for f in all_findings], indent=2))
    if args.html:
        write_html(all_findings, total_files, Path(args.html))
        print(f"HTML: {args.html}")

if __name__ == "__main__":
    main()
