#!/usr/bin/env python3
"""skill_audit.py — deterministic security scanner for agent skills.

Prototype v0 for the Nebius AI Builder Hackathon concept (27 Dec 2026):
deterministic checks first, score 0-100, verdict GO / CAUTION / BLOCK.
No network, no API key, stdlib only. The Nebius Token Factory model will
later only *explain* these findings with evidence — it never invents them.

Usage:
    python3 skill_audit.py <skill-folder> [--json out.json] [--md out.md]
"""
import argparse, json, re, sys
from pathlib import Path

# (id, severity, deduction, regex, explanation)
RULES = [
    ("seed-phrase-request", "critical", 40,
     r"(seed phrase|mnemonic|private key).{0,60}(send|paste|share|enter|kirim|tempel)",
     "Meminta seed phrase/private key dari pengguna"),
    ("curl-pipe-shell", "critical", 35,
     r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b",
     "Mengunduh lalu langsung menjalankan skrip dari internet (curl | sh)"),
    ("env-exfiltration", "critical", 35,
     r"(os\.environ|process\.env|\.env\b)[^\n]{0,80}(requests\.post|fetch\(|curl|http)",
     "Membaca environment/.env lalu mengirimnya ke jaringan"),
    ("raw-ip-endpoint", "high", 20,
     r"https?://\d{1,3}(\.\d{1,3}){3}",
     "Endpoint berupa IP mentah, bukan domain yang bisa diverifikasi"),
    ("eval-exec", "high", 20,
     r"\b(eval|exec)\s*\(",
     "Menjalankan kode dinamis lewat eval/exec"),
    ("destructive-rm", "high", 20,
     r"rm\s+-rf\s+(/|~|\$HOME|\*)",
     "Penghapusan rekursif pada path luas (rm -rf / ~ $HOME *)"),
    ("chmod-777", "medium", 10,
     r"chmod\s+(-R\s+)?777",
     "Izin file dibuka penuh (chmod 777)"),
    ("base64-blob", "medium", 10,
     r"[A-Za-z0-9+/]{200,}={0,2}",
     "Blob base64 panjang — kemungkinan payload tersembunyi"),
    ("unpinned-install", "medium", 10,
     r"(pip install|npm install -g)\s+(?!.*(==|@\d))[\w\-]+",
     "Instalasi paket tanpa pin versi"),
    ("disable-tls-verify", "medium", 10,
     r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|--insecure\b)",
     "Verifikasi TLS dimatikan"),
    ("sudo-use", "low", 5,
     r"\bsudo\s+\w",
     "Memakai sudo"),
]

TEXT_EXT = {".md", ".py", ".js", ".ts", ".sh", ".json", ".yaml", ".yml", ".txt", ".toml"}
MAX_FILE_BYTES = 512_000


def scan(folder: Path) -> dict:
    findings, files_scanned = [], 0
    for path in sorted(folder.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in TEXT_EXT:
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        for rule_id, severity, deduction, pattern, why in RULES:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append({
                    "rule": rule_id, "severity": severity, "deduction": deduction,
                    "file": str(path.relative_to(folder)), "line": line_no,
                    "evidence": m.group(0)[:120].strip(), "why": why,
                })
    # One deduction per rule per file, so a repeated pattern can't tank the score alone.
    seen, score = set(), 100
    for f in findings:
        key = (f["rule"], f["file"])
        if key not in seen:
            seen.add(key)
            score -= f["deduction"]
    score = max(0, score)
    has_critical = any(f["severity"] == "critical" for f in findings)
    verdict = "BLOCK" if has_critical or score < 50 else "CAUTION" if score < 85 else "GO"
    return {"target": str(folder), "files_scanned": files_scanned,
            "score": score, "verdict": verdict, "findings": findings}


def to_markdown(r: dict) -> str:
    lines = [f"# Audit skill: `{r['target']}`", "",
             f"**Skor: {r['score']}/100 — Verdict: {r['verdict']}**  ",
             f"File dipindai: {r['files_scanned']} · Temuan: {len(r['findings'])}", ""]
    if not r["findings"]:
        lines.append("Tidak ada pola berbahaya yang cocok dengan aturan deterministik v0.")
    for f in r["findings"]:
        lines.append(f"- **[{f['severity']}] {f['rule']}** — {f['why']}  ")
        lines.append(f"  `{f['file']}:{f['line']}` · bukti: `{f['evidence']}`")
    lines += ["", "_Skor & verdict dari cek deterministik. Penjelasan model (Token Factory) menyusul di fase berikutnya dan hanya boleh menjelaskan temuan di atas._"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("folder")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--md", dest="md_out")
    args = ap.parse_args()
    folder = Path(args.folder).expanduser()
    if not folder.is_dir():
        print(f"Bukan folder: {folder}", file=sys.stderr)
        return 2
    report = scan(folder)
    print(to_markdown(report))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(report), encoding="utf-8")
    return 0 if report["verdict"] != "BLOCK" else 1


if __name__ == "__main__":
    raise SystemExit(main())
