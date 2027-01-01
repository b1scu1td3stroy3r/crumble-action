"""Check the files a pull request adds or changes for dangerous serialised data.

Files are fetched from GitHub's API and read as bytes. Nothing from the pull
request is checked out, imported, loaded or run.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass

from crumble import analyze, detect, normalize, triage

LEVELS = ["none", "low", "medium", "high", "critical"]
MARKER = "<!-- crumble-action -->"
MAX_FILE = 20 * 1024 * 1024
MAX_MEMBERS = 50
MAX_ROWS = 50

# Names that usually hold serialised data. Anything else has to start with an
# unmistakable signature, so ordinary source files and images aren't flagged.
EXTENSIONS = (
    ".pkl", ".pickle", ".p", ".joblib", ".pt", ".pth", ".ckpt", ".bin",
    ".ser", ".marshal", ".dat", ".phpser", ".viewstate",
)
SIGNATURES = re.compile(
    rb"\x80[\x02-\x05]"                            # Python pickle, protocol 2 to 5
    rb"|\xac\xed\x00\x05"                          # Java
    rb"|\x04\x08[\[{oIu:\"]"                       # Ruby Marshal
    rb"|\x00\x01\x00\x00\x00\xff\xff\xff\xff",     # .NET BinaryFormatter
    re.DOTALL,
)


@dataclass
class Finding:
    path: str
    severity: str
    what: str
    names: list[str]


class GitHub:
    def __init__(self, token: str, api: str):
        self.token, self.api = token, api.rstrip("/")

    def call(self, method: str, path: str, body=None, raw: bool = False, limit: int | None = None):
        req = urllib.request.Request(
            self.api + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "crumble-action",
                "Content-Type": "application/json",
            })
        with urllib.request.urlopen(req, timeout=60) as res:
            data = res.read() if limit is None else res.read(limit)
        return data if raw else json.loads(data)

    def pages(self, path: str):
        for page in range(1, 31):  # GitHub lists at most 3,000 files
            batch = self.call("GET", f"{path}?per_page=100&page={page}")
            yield from batch
            if len(batch) < 100:
                return


def judge(data: bytes, path: str) -> Finding | None:
    norm = normalize(data)
    fmt, _confidence, _reason = detect(norm)
    if fmt == "unknown":
        return None
    a = analyze(fmt, norm)
    v = triage(a)
    return Finding(path, v.severity, v.headline, a.classes)


def check_file(data: bytes, path: str) -> tuple[list[Finding], str | None]:
    """Findings for one file, and a reason if some of it couldn't be checked."""
    if data.startswith(b"version https://git-lfs"):
        return [], "stored in Git LFS"
    if data[:4] == b"PK\x03\x04":
        return check_zip(data, path)
    if not path.lower().endswith(EXTENSIONS) and not SIGNATURES.match(data):
        return [], None
    found = judge(data, path)
    return ([found] if found else []), None


def check_zip(data: bytes, path: str) -> tuple[list[Finding], str | None]:
    """PyTorch files are zips with a pickle inside."""
    found: list[Finding] = []
    skipped = None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            inside = [i for i in z.infolist() if i.filename.lower().endswith((".pkl", ".pickle", ".joblib"))]
            if len(inside) > MAX_MEMBERS:
                skipped = f"only the first {MAX_MEMBERS} pickles inside were checked"
            for info in inside[:MAX_MEMBERS]:
                with z.open(info) as fh:
                    blob = fh.read(MAX_FILE + 1)
                if len(blob) > MAX_FILE:
                    skipped = "a pickle inside is too big"
                    continue
                f = judge(blob, f"{path} > {info.filename}")
                if f:
                    found.append(f)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, ValueError) as e:
        skipped = f"the zip couldn't be read ({type(e).__name__})"
    except Exception as e:  # zlib.error and friends from a deliberately broken archive
        skipped = f"the zip couldn't be read ({type(e).__name__})"
    return found, skipped


def code(text: str, limit: int = 120) -> str:
    """Untrusted text as inline code: it can't add links, mentions or table cells."""
    text = "".join(c if c.isprintable() else "?" for c in text)
    text = text.replace("`", "'").replace("|", "¦")
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return f"`{text or '?'}`"


def worst(findings: list[Finding]) -> str:
    return max((f.severity for f in findings), key=LEVELS.index, default="none")


def report(findings: list[Finding], skipped: list[tuple[str, str]]) -> str:
    lines = [MARKER, "### crumble check", ""]
    if findings:
        findings = sorted(findings, key=lambda f: -LEVELS.index(f.severity))
        lines += ["This pull request has serialised data in it. Loading one of these files can run code.", "",
                  "| File | Severity | What it is | Refers to |", "|---|---|---|---|"]
        for f in findings[:MAX_ROWS]:
            names = ", ".join(code(n, 60) for n in f.names[:5]) or "-"
            more = f" and {len(f.names) - 5} more" if len(f.names) > 5 else ""
            lines.append(f"| {code(f.path)} | **{f.severity}** | {f.what} | {names}{more} |")
        if len(findings) > MAX_ROWS:
            lines.append(f"\n...and {len(findings) - MAX_ROWS} more.")
        lines += ["", "**High** doesn't always mean an attack: ordinary machine learning models use the same "
                  "instructions. **Critical** means it names something dangerous, like a shell command."]
    else:
        lines.append("No dangerous serialised data found in the files I could check.")
    if skipped:
        lines += ["", "**Not fully checked:**", ""]
        lines += [f"- {code(p)}: {why}" for p, why in skipped[:MAX_ROWS]]
        if len(skipped) > MAX_ROWS:
            lines.append(f"- ...and {len(skipped) - MAX_ROWS} more.")
    lines += ["", "<sub>Files are only read, never loaded or run. "
              "[crumble](https://github.com/b1scu1td3stroy3r/crumble)</sub>"]
    return "\n".join(lines)


def post(gh: GitHub, repo: str, number: int, body: str, needed: bool) -> None:
    """Keep to one comment: update ours if it's there, add one only if there's news."""
    try:
        ours = next((c for c in gh.pages(f"/repos/{repo}/issues/{number}/comments")
                     if c["body"].startswith(MARKER) and c["user"]["type"] == "Bot"), None)
        if ours:
            gh.call("PATCH", f"/repos/{repo}/issues/comments/{ours['id']}", {"body": body})
        elif needed:
            gh.call("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
    except urllib.error.HTTPError as e:
        if e.code not in (403, 404):
            raise
        print("::notice::crumble can't comment here (normal for pull requests from forks). See the job summary.")


def append(variable: str, text: str) -> None:
    if os.environ.get(variable):
        with open(os.environ[variable], "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def main() -> int:
    fail_on = os.environ.get("CRUMBLE_FAIL_ON", "critical").strip().lower()
    if fail_on != "never" and fail_on not in LEVELS[1:]:
        print("::error::fail-on must be low, medium, high, critical or never.")
        return 2
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        pr = json.load(fh).get("pull_request")
    if not pr:
        print("::error::crumble check only works on pull_request events.")
        return 2

    repo, number = os.environ["GITHUB_REPOSITORY"], pr["number"]
    gh = GitHub(os.environ["CRUMBLE_TOKEN"], os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    findings: list[Finding] = []
    skipped: list[tuple[str, str]] = []
    count = 0
    for f in gh.pages(f"/repos/{repo}/pulls/{number}/files"):
        if f["status"] == "removed" or not f.get("sha"):
            continue
        count += 1
        try:
            data = gh.call("GET", f"/repos/{repo}/git/blobs/{f['sha']}", raw=True, limit=MAX_FILE + 1)
        except urllib.error.HTTPError as e:
            skipped.append((f["filename"], f"GitHub wouldn't send it ({e.code})"))
            continue
        if len(data) > MAX_FILE:
            skipped.append((f["filename"], f"bigger than {MAX_FILE // 1024 // 1024} MB"))
            continue
        found, why = check_file(data, f["filename"])
        findings += found
        if why:
            skipped.append((f["filename"], why))

    top = worst(findings)
    body = report(findings, skipped)
    append("GITHUB_STEP_SUMMARY", body)
    append("GITHUB_OUTPUT", f"severity={top}")
    if os.environ.get("CRUMBLE_COMMENT", "true").lower() != "false":
        post(gh, repo, number, body, needed=bool(findings or skipped))
    print(f"Checked {count} file(s): {len(findings)} with serialised data, worst severity {top}.")
    if fail_on != "never" and LEVELS.index(top) >= LEVELS.index(fail_on):
        print(f"::error::crumble found {top} serialised data. See the job summary.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
