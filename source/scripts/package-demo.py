"""Build the public offline rehearsal kit from the example console and its guide."""
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import zipfile

SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE.parent
DEST = ROOT / "demo"
ARCHIVE = "L4-Unify-Demo.zip"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def text(s):
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", html.escape(s))


def presenter():
    source = (ROOT / "docs/presentation.md").read_text(encoding="utf-8")
    sections = source.split("\n## ")
    require(len(sections) == 4, "Check the presentation guide sections.")
    result = ['''<!doctype html><html lang="ko"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>L4 Unify 발표 진행표</title><style>
*{box-sizing:border-box}body{font:16px/1.55 "Malgun Gothic",sans-serif;color:#162744;
background:#edf2fa;margin:0 auto;max-width:990px;padding:16px;word-break:keep-all}
article{padding:28px 36px;margin:0 0 20px;background:white;border-radius:16px}
header{display:flex;justify-content:space-between;align-items:center;color:#2156ba;font-weight:bold}
a{background:#215bd6;color:white;text-decoration:none;padding:9px 16px;border-radius:9px}
h1{font-size:25px;margin:20px 0 8px}p,table{font-size:14px}table{border-collapse:collapse;width:100%}
th,td{vertical-align:top;border-bottom:1px solid #d4dfeb;text-align:left;padding:10px}
th{background:#152843;color:white}td:first-child{color:#2456b4;font-weight:bold}td:nth-child(2){width:51%}
tr:nth-child(odd) td{background:#f1f6ff}b{color:#15489e}
@page{size:A4;margin:13mm}@media print{body,article{background:white;margin:0;padding:0}
article+article{break-before:page}a{display:none}p,table{font-size:11.5px;line-height:1.4}
td,th{padding:6px}tr{break-inside:avoid}h1{font-size:19px}th{color:#142845;background:#ddd}}
@media screen and (max-width:700px){article{padding:12px}td,th{padding:6px;overflow-wrap:anywhere}}
</style></head><body>''']
    for number, section in enumerate(sections[2:], 1):
        result.append(f'<article><header>L4 Unify · {number} / 2<a href="demo.html">데모 열기</a></header>')
        lines = section.strip().splitlines()
        result.append("<h1>" + text(lines[0]) + "</h1>")
        if number == 1:
            result.append("<p>압축을 풀고 demo.html을 Chrome이나 Edge로 엽니다. F11로 전체 화면을 켭니다.</p>")
            result.extend("<p>" + text(s[2:]) + "</p>" for s in sections[1].splitlines() if s.startswith("- "))
        result.append("<table>")
        rows = [s for s in lines if s.startswith("|") and not s.startswith("|---")]
        require(len(rows) == (8 if number == 1 else 15), "Check rehearsal step and menu counts.")
        for index, row in enumerate(rows):
            tag = "td" if index else "th"
            cells = row.split("|")[1:-1]
            require(len(cells) == 3, "Unexpected guide columns.")
            result.append("<tr>" + "".join(f"<{tag}>{text(s.strip())}</{tag}>" for s in cells) + "</tr>")
        result.append("</table><p>" + text(lines[-1]) + "</p></article>")
    return ("".join(result) + "</body></html>").encode("utf-8")


def notices():
    parts = ["L4 Unify offline demo", "Vendor names and marks identify the represented products."]
    for name in ("react", "react-dom", "scheduler", "lucide-react", "zod"):
        folder = SOURCE / "node_modules" / name
        version = json.loads((folder / "package.json").read_text(encoding="utf-8"))["version"]
        parts.extend([name + " " + version, (folder / "LICENSE").read_text(encoding="utf-8")])
    parts.append((SOURCE / "docs/shadcn-admin-LICENSE.txt").read_text(encoding="utf-8"))
    return "\n\n".join(parts).encode("utf-8")


def main():
    subprocess.run(["node", "scripts/build-demo.mjs"], cwd=SOURCE, check=True)
    page = (SOURCE / "public/demo.html").read_bytes()
    js = page.split(b"<script>", 1)[1].rsplit(b"</script>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(js).digest())
    require(b"script-src 'sha256-" + digest + b"'" in page and b"connect-src 'none'" in page,
            "Verify the script hash and offline policy.")
    require(not re.search(rb"\bfetch\s*\(|<(?:iframe|script)[^>]+\bsrc\s*=", page, re.I),
            "Unexpected online resource.")
    files = {"demo.html": page, "guide.html": presenter(), "THIRD-PARTY-NOTICES.txt": notices()}
    for name, content in files.items():
        require(not re.search(rb"\.chatgpt\.site|192\.168\.|BEGIN [A-Z ]*PRIVATE KEY|github_pat_|gh[pousr]_|"
                              rb"appgprj_|C:[/\\]+Users[/\\]|(?:[a-f0-9]{2}:){31}[a-f0-9]{2}", content, re.I),
                "Check for private data in " + name)
    DEST.mkdir(exist_ok=True)
    target = DEST / ARCHIVE
    with zipfile.ZipFile(target, "w") as archive:
        for name, content in files.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, content, zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(target) as archive:
        require(archive.testzip() is None and set(archive.namelist()) == set(files) and
                all(archive.read(n) == data for n, data in files.items()), "Invalid archive")
    checksum = hashlib.sha256(target.read_bytes()).hexdigest()
    (DEST / "SHA256SUMS").write_bytes(f"{checksum}  {ARCHIVE}\n".encode("ascii"))
    print(f"{target.name}  {checksum}")


if __name__ == "__main__":
    main()
