"""Wiki verification: runs every example that the wiki pages show and compares it with the output on the page.

Usage: python 2026-12-05-wiki-verify.py <folder of the released repository> <wiki folder>

An example is a ```sh block followed by a ```text block. Blocks after an "outputs: skip" comment are left out. The saved email
on Checker-Commands is written to message.eml in the repository folder, so give it an unpacked release and no working copy.
Exit 1 when an output differs; the difference is printed. Until 0.2.1 this file held the cases itself and fell behind the pages.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT, WIKI = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
sys.stdout.reconfigure(encoding="utf-8")
ran = bad = 0
for page in sorted(WIKI.glob("*.md")):
    text = page.read_text(encoding="utf-8")
    mail = re.search(r"in `message\.eml`:.*?```text\n(.*?)```", text, re.S)
    if mail:
        (ROOT / "message.eml").write_text(mail[1], encoding="utf-8", newline="\n")
    for cmd, want in re.findall(r"```sh\n([^`]*?sw\.py[^`]*?)\n```\n\n```text\n(.*?)\n```", text, re.S):
        stdin, _, line = cmd.rpartition(" | ")
        args = [re.sub(r'\\"', '"', a or b) for a, b in re.findall(r'"([^"]*)"|(\S+)', line)][1:]
        r = subprocess.run([sys.executable, "-X", "utf8", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                           input=stdin.split('"')[1] if stdin else None)
        got = (r.stdout + r.stderr).rstrip()
        ran += 1
        same = got == want.rstrip()
        bad += not same
        print(f"=== {page.stem}: {cmd}\n{got}\n{'' if same else f'DIFFERS from the page:{chr(10)}{want}{chr(10)}'}")
print(f"{ran} examples, {bad} differ")
sys.exit(bad > 0)
