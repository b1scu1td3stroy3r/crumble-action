"""Runs check.py for real against a pretend GitHub API."""
import bz2, gzip, io, json, lzma, os, pickle, subprocess, sys, tempfile, threading, unittest, zipfile
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANARY = Path(tempfile.gettempdir()) / "crumble-action-canary"


class Hostile:
    def __reduce__(self):
        return (os.system, (f"touch {CANARY}",))


HOSTILE = pickle.dumps(Hostile())


def zipped(blob, name="archive/data.pkl"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, blob)
    return out.getvalue()


class Run:
    def __init__(self, files, fail_on="critical", comments=(), deny=False, event="pull_request", changed=0):
        self.sent, outer = [], self
        names = list(files)

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def reply(self, code, data):
                self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            def do_GET(self):
                path, _, q = self.path.partition("?")
                if "/git/blobs/" in path:
                    return self.reply(200, files[names[int(path.rsplit("/", 1)[1])]])
                page = int(q.rsplit("page=", 1)[1])
                rows = ([{"filename": n, "sha": str(i), "status": "added"} for i, n in enumerate(names)]
                        if path.endswith("/files") else list(comments))
                self.reply(200, json.dumps(rows[(page - 1) * 100:page * 100]).encode())
            def write(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if deny: return self.reply(403, b"{}")
                outer.sent.append((self.command, self.path, body["body"])); self.reply(201, b"{}")
            do_POST = do_PATCH = write

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            d = Path(d); (d / "e.json").write_text(json.dumps({event: {"number": 7, "changed_files": changed}}))
            r = subprocess.run([sys.executable, str(ROOT / "check.py")], capture_output=True, text=True, cwd=d, env={
                **os.environ, "GITHUB_EVENT_PATH": str(d / "e.json"), "GITHUB_REPOSITORY": "o/r",
                "GITHUB_API_URL": f"http://127.0.0.1:{srv.server_port}", "CRUMBLE_TOKEN": "t", "NO_PROXY": "127.0.0.1",
                "no_proxy": "127.0.0.1", "CRUMBLE_FAIL_ON": fail_on, "GITHUB_STEP_SUMMARY": str(d / "s"), "GITHUB_OUTPUT": str(d / "o")})
            self.code, self.out = r.returncode, r.stdout + r.stderr
            self.summary = (d / "s").read_text() if (d / "s").exists() else ""
            self.output = (d / "o").read_text().strip() if (d / "o").exists() else ""
        srv.shutdown(); srv.server_close()


class Check(unittest.TestCase):
    def setUp(self): CANARY.unlink(missing_ok=True)
    def tearDown(self): self.assertFalse(CANARY.exists(), "a blob was run")

    def test_hostile_pickle_fails_and_comments_once(self):
        r = Run({"model.pkl": HOSTILE, "app.py": b"print(1)\n"})
        self.assertEqual((r.code, r.output, len(r.sent)), (1, "severity=critical", 1), r.out)
        self.assertIn("system", r.sent[0][2])

    def test_hidden_under_an_innocent_name(self):
        self.assertEqual(Run({"logo.png": HOSTILE}).code, 1)

    def test_inside_a_pytorch_style_zip(self):
        r = Run({"weights.pt": zipped(HOSTILE)})
        self.assertEqual(r.code, 1, r.out); self.assertIn("weights.pt > archive/data.pkl", r.summary)

    def test_hiding_places(self):
        npy = b"\x93NUMPY\x01\x00\x76\x00" + b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }".ljust(117) + b"\n"
        files = {
            "gz.pkl.gz": gzip.compress(HOSTILE), "gz.png": gzip.compress(HOSTILE),
            "text.pkl.bz2": bz2.compress(pickle.dumps(Hostile(), 0)), "xz.joblib": lzma.compress(HOSTILE),
            "other-name.pt": zipped(HOSTILE, "archive/data.bin"), "no-extension.zip": zipped(HOSTILE, "notes"),
            "junk-first.pt": b"\x89PNG junk" + zipped(HOSTILE), "zip-in-zip.zip": zipped(zipped(HOSTILE), "inner"),
            "array.npy": npy + HOSTILE, "arrays.npz": zipped(npy + HOSTILE, "a.npy"),
            "second.pkl": pickle.dumps(1) + HOSTILE, "zip-on-the-end.pkl": HOSTILE + zipped(b"fine", "a.txt"),
        }
        r = Run(files)
        rows = [l for l in r.summary.splitlines() if "**critical**" in l and l.startswith("|")]
        for name in files:
            with self.subTest(name): self.assertTrue(any(f"`{name}" in l for l in rows), r.summary)

    def test_ordinary_archives_and_arrays_stay_quiet(self):
        numbers = b"\x93NUMPY\x01\x00\x76\x00" + b"{'descr': '<f4', 'fortran_order': False, 'shape': (2,), }".ljust(117) + b"\n"
        r = Run({"src.tar.gz": gzip.compress(b"hello " * 999), "a.docx": zipped(b"<xml/>", "word/document.xml"),
                 "n.npy": numbers + b"\x80\x04\x80\x02\xff\xff\xff\xff", "w.zip": zipped(b"\x80\x04\xff\xff\xff", "archive/data/0"),
                 "big.zip": zipped(b"\0" * (21 * 1024 * 1024), "weights")})
        self.assertEqual((r.code, r.sent, r.output), (0, [], "severity=none"), r.out + r.summary)

    def test_nested_zips_share_one_limit(self):
        def pack(items):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
                for i, b in enumerate(items): z.writestr(str(i), b)
            return out.getvalue()
        inner = pack([b"\0" * (19 << 20)] * 10)
        r = Run({"many.zip": pack([pack([b"x"] * 90)] * 60), "bomb.zip": pack([inner] * 200), "deep.zip": pack([pack([pack([b"x"])])]),
                 "big.zip": pack([b"\x1f\x8b\x08" + b"\0" * (21 << 20)])})
        self.assertEqual(r.code, 0, r.out)
        for s in ("first 5,000 files", "too much inside", "too many zips", "a file inside is too big"): self.assertIn(s, r.summary)

    def test_says_when_github_left_files_out(self):
        r = Run({"a.py": b"x"}, changed=3500)
        self.assertEqual(len(r.sent), 1, r.out); self.assertIn("3,499 more files", r.summary)

    def test_ordinary_files_stay_quiet(self):
        r = Run({"README.md": b"(hello there.", "a.py": b"c = 1.", "x.php": b"a:1", "i.png": b"\x89PNG\r\n", "e.txt": b""})
        self.assertEqual((r.code, r.sent, r.output), (0, [], "severity=none"), r.out)

    def test_ordinary_model_is_reported_but_passes(self):
        r = Run({"m.pkl": pickle.dumps(OrderedDict(a=1))})
        self.assertEqual((r.code, len(r.sent)), (0, 1), r.out); self.assertIn("**high**", r.summary)
        self.assertEqual(Run({"m.pkl": pickle.dumps(OrderedDict(a=1))}, fail_on="high").code, 1)

    def test_updates_its_own_comment_and_not_an_impostors(self):
        fake = {"id": 1, "body": "<!-- crumble-action --> all fine", "user": {"type": "User"}}
        ours = {"id": 2, "body": "<!-- crumble-action -->\nold", "user": {"type": "Bot"}}
        r = Run({"a.py": b"x"}, comments=[fake, ours])
        self.assertEqual([s[:2] for s in r.sent], [("PATCH", "/repos/o/r/issues/comments/2")], r.out)

    def test_fork_without_permission_still_fails_and_explains(self):
        r = Run({"m.pkl": HOSTILE}, deny=True)
        self.assertEqual(r.code, 1, r.out); self.assertIn("critical", r.summary); self.assertIn("forks", r.out)

    def test_file_names_cannot_inject_markdown(self):
        r = Run({"a`|@everyone\n[x](http://evil).pkl": HOSTILE})
        row = [l for l in r.summary.splitlines() if "evil" in l]
        self.assertEqual(len(row), 1); self.assertTrue(row[0].startswith("| `a'¦@everyone?[x](http://evil).pkl` |"), row)

    def test_says_what_it_could_not_check(self):
        r = Run({"big.pkl": b"\x80\x04" + b"0" * (20 * 1024 * 1024), "l.pkl": b"version https://git-lfs.github.com/spec/v1\n",
                 "bad.pt": b"PK\x03\x04rubbish", "bomb.pt": zipped(b"\0" * (21 * 1024 * 1024))})
        self.assertEqual(r.code, 0, r.out)
        for s in ("bigger than 20 MB", "Git LFS", "couldn't be read", "too big"): self.assertIn(s, r.summary)

    def test_more_than_a_page_of_files(self):
        files = {f"f{i}.txt": b"x" for i in range(150)}; files["z.pkl"] = HOSTILE
        self.assertEqual(Run(files).code, 1)

    def test_bad_settings_and_events(self):
        self.assertEqual(Run({}, fail_on="banana").code, 2); self.assertEqual(Run({}, event="push").code, 2)
        self.assertEqual(Run({"m.pkl": HOSTILE}, fail_on="never").code, 0)


if __name__ == "__main__":
    unittest.main()
