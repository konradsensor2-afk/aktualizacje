"""Mirror encrypted update packages only; never imports keys or plaintext."""
import hashlib
import json
import pathlib
import re
import tempfile
import urllib.parse
import urllib.request
import shutil

BASE = "https://konradszewcctvg.org/updates/sokol/"
NAME = re.compile(r"[0-9a-f]{24}\.bin")
HEX = re.compile(r"[0-9a-f]{64}")
MAX_FILE = 90 * 1024 * 1024 + 64
ROOT = pathlib.Path(__file__).resolve().parent

class TrustedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        if url.scheme != "https" or not re.fullmatch(r"[a-z0-9]+\.(?:eu\.)?r2\.cloudflarestorage\.com", url.hostname or ""):
            raise ValueError("Untrusted redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def remote(name):
    return urllib.request.build_opener(TrustedRedirect()).open(
        urllib.request.Request(BASE + name, headers={"User-Agent": "Encrypted-Update-Mirror/1.0", "Cache-Control": "no-cache"}), timeout=80)

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def validate(record, manifest=False):
    name = record.get("name")
    size = record.get("size")
    limit = 1048576 if manifest else MAX_FILE
    if not isinstance(name, str) or (name != "lista.bin" if manifest else not NAME.fullmatch(name)):
        raise ValueError("Invalid name")
    if type(size) is not int or not 64 <= size <= limit or not HEX.fullmatch(str(record.get("sha256", ""))):
        raise ValueError("Invalid metadata")
    return name

def download(record, destination):
    n = 0
    h = hashlib.sha256()
    with remote(record["name"]) as source, destination.open("wb") as target:
        while True:
            data = source.read(1024 * 1024)
            if not data:
                break
            n += len(data)
            if n > record["size"]:
                raise ValueError("Oversized encrypted file")
            h.update(data)
            target.write(data)
    if n != record["size"] or h.hexdigest() != record["sha256"]:
        raise ValueError("Encrypted file integrity mismatch")

def sync():
    with remote("mirror.json") as response:
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("Oversized index")
    index = json.loads(raw)
    files = index["files"]
    if not isinstance(files, list) or len(files) > 6:
        raise ValueError("Invalid file count")
    manifest = index["manifest"]
    names = [validate(x) for x in files]
    validate(manifest, True)
    if len(set(names)) != len(names):
        raise ValueError("Duplicate names")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        for record in [*files, manifest]:
            path = ROOT / record["name"]
            if path.is_file() and path.stat().st_size == record["size"] and digest(path) == record["sha256"]:
                continue
            download(record, tmp / record["name"])
        # Commit only a consistent snapshot; verify manifest against the same index.
        for record in [*files, manifest]:
            staged = tmp / record["name"]
            if staged.exists():
                shutil.move(staged, ROOT / record["name"])
        for path in ROOT.glob("*.bin"):
            if NAME.fullmatch(path.name) and path.name not in names:
                path.unlink()
    print("Encrypted snapshot verified:", len(files), "packages")

if __name__ == "__main__":
    sync()
