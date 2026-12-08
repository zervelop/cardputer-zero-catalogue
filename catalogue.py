#!/usr/bin/env python3
"""Build and verify the official Cardputer Zero catalogue."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

import ed25519

ROOT = Path(__file__).resolve().parent
FEED = "hydro-workshop/cardputer-zero-catalogue"
DOMAIN = b"cardputer-zero-catalogue-v1\n"
ENDPOINT = "v1/index.json"
REPOSITORIES = {
    "files": "cardputer-zero-files",
    "store": "cardputer-zero-store",
    "terminal": "cardputer-zero-terminal",
}
TARGET = "aarch64-linux-gnu"
PROTOCOL = 1
FORMAT = "cz-app-tar-gz-v1"
MAX_BINARY = 8 * 1024 * 1024
MAX_ASSET = 9 * 1024 * 1024
MAX_TAR = 9 * 1024 * 1024
MAX_PAYLOAD = 64 * 1024
MAX_ENVELOPE = 96 * 1024
MAX_REVISION = 2**53 - 1
MAX_LIFETIME = timedelta(days=7)
RELEASE_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii") + b"\n"


def load_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    def non_finite(value):
        raise ValueError(f"Invalid JSON constant: {value}")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=non_finite)


def fields(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()), f"Expected fields: {keys}")


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def hex_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def version_key(value):
    match = (type(value) is str
             and re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})-alpha", value))
    require(match, "Unsupported version (expected MAJOR.MINOR-alpha)")
    return tuple(map(int, match.groups()))


def timestamp(value):
    require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
                                               r"[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
            "Expected UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def bounded_text(value, limit):
    return (type(value) is str and 0 < len(value) <= limit and value == value.strip()
            and all(" " <= char <= "~" for char in value))


def validate_entry(entry):
    fields(entry, "id name description version shell_protocol target package_format url size sha256")
    app = entry["id"]
    require(type(app) is str and app in REPOSITORIES, "Unknown official application ID")
    require(bounded_text(entry["name"], 32), f"{app}: invalid name")
    require(bounded_text(entry["description"], 160), f"{app}: invalid description")
    version = entry["version"]
    version_key(version)
    require(integer(entry["shell_protocol"], PROTOCOL, PROTOCOL), f"{app}: unsupported Shell protocol")
    require(entry["target"] == TARGET, f"{app}: unsupported architecture")
    require(entry["package_format"] == FORMAT, f"{app}: unsupported package format")
    repo = REPOSITORIES[app]
    urls = {
        f"https://github.com/{org}/{repo}/releases/download/"
        f"v{version}/{repo}-{version}-{TARGET}.tar.gz"
        for org in ("hydro-workshop", "zervelop")
    }
    require(type(entry["url"]) is str and entry["url"] in urls,
            f"{app}: expected exact versioned release URL")
    require(integer(entry["size"], 1, MAX_ASSET), f"{app}: invalid asset size")
    require(hex_digest(entry["sha256"]), f"{app}: invalid SHA-256")
    return app


def entries_from(directory):
    require(directory.is_dir(), "Missing app source directory")
    entries = []
    for file in sorted(directory.iterdir()):
        if file.name == ".gitkeep":
            continue
        require(file.suffix == ".json" and file.is_file() and not file.is_symlink(),
                f"{file}: expected an app source JSON file")
        entry = load_json(read_bounded(file, 4096))
        require(validate_entry(entry) == file.stem, f"{file}: filename must equal app ID")
        entries.append(entry)
    return entries


def validate_payload(payload):
    fields(payload, "schema feed revision issued_at expires_at apps")
    require(integer(payload["schema"], 1, 1) and payload["feed"] == FEED, "Unsupported feed or schema")
    require(integer(payload["revision"], 1, MAX_REVISION), "Invalid revision")
    issued, expires = timestamp(payload["issued_at"]), timestamp(payload["expires_at"])
    require(timedelta(0) < expires - issued <= MAX_LIFETIME, "Invalid catalogue lifetime")
    require(type(payload["apps"]) is list and len(payload["apps"]) <= len(REPOSITORIES),
            "Invalid app list")
    ids = [validate_entry(app) for app in payload["apps"]]
    require(ids == sorted(set(ids)), "App IDs must be unique and sorted")
    return issued, expires


def payload_bytes(directory, revision, issued, expires):
    payload = dict(schema=1, feed=FEED, revision=revision, issued_at=issued, expires_at=expires,
                   apps=entries_from(directory))
    validate_payload(payload)
    return json_bytes(payload)


def base64_value(data):
    return base64.b64encode(data).decode("ascii")


def decode64(value, max_size):
    require(type(value) is str and len(value) <= 4 * ((max_size + 2) // 3), "Invalid base64 length")
    data = base64.b64decode(value, validate=True)
    require(len(data) <= max_size and base64_value(data) == value, "Invalid canonical base64")
    return data


def envelope(payload, seed):
    public, signature = ed25519.sign(DOMAIN + payload, seed)
    return json_bytes(dict(payload=base64_value(payload), key_id=digest(public),
                           signature=base64_value(signature)))


def verify_envelope(raw, public, *, now, floor=0, previous_digest=None, browse=False):
    """Return verified metadata and state to persist in a single transaction."""
    require(len(raw) <= MAX_ENVELOPE, "Envelope too large")
    require(len(public) == 32, "Expected a pinned 32-byte catalogue public key")
    require(integer(floor, 0, MAX_REVISION), "Invalid revision floor")
    require(previous_digest is None or (floor > 0 and hex_digest(previous_digest)),
            "Invalid previous digest")
    doc = load_json(raw)
    fields(doc, "key_id payload signature")
    require(doc["key_id"] == digest(public), "Catalogue key does not match the pin")
    payload = decode64(doc["payload"], MAX_PAYLOAD)
    signature = decode64(doc["signature"], 64)
    require(ed25519.verify(DOMAIN + payload, signature, public), "Invalid catalogue signature")
    data = load_json(payload)
    issued, expires = validate_payload(data)
    revision = data["revision"]
    sha256 = digest(payload)
    require(revision >= floor, "Catalogue rollback")
    if revision == floor and previous_digest is not None:
        require(sha256 == previous_digest, "Different catalogue at the same revision")
    # Cache browse is only valid against the previously persisted envelope/digest pair.
    if browse:
        require(revision == floor and previous_digest == sha256, "No matching verified cache")
    else:
        require(now is not None and issued <= now < expires, "Catalogue is not current")
    return data, {"revision": revision, "payload_sha256": sha256}


def read_bounded(path, limit):
    with path.open("rb") as stream:
        result = stream.read(limit + 1)
    require(len(result) <= limit, f"{path}: file too large")
    return result


def asset_files(entry, raw, release_key):
    """Verify release bytes and return only validated Shell inbox members."""
    app = validate_entry(entry)
    require(len(raw) == entry["size"] and digest(raw) == entry["sha256"], f"{app}: asset mismatch")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        archive = stream.read(MAX_TAR + 1)
    require(len(archive) <= MAX_TAR and len(archive) % 512 == 0, "Invalid tar size")
    binary = f"cardputer-zero-{app}"
    limits = {binary: MAX_BINARY, binary + ".manifest": 256, binary + ".manifest.sig": 64}
    if app == "terminal":
        limits["libvterm-LICENSE"] = 64 * 1024
    bundle = {}
    end = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:", encoding="ascii",
                      errors="strict") as tar:
        for member in tar:
            name = member.name
            require(member.offset == end and member.offset_data == end + 512
                    and archive[end:end + 100].split(b"\0", 1)[0] == name.encode("ascii")
                    and archive[end + 257:end + 265] == b"ustar\00000"
                    and archive[end + 345:end + 500] == bytes(155)
                    and member.type == tarfile.REGTYPE and name in limits and name not in bundle
                    and 0 < member.size <= limits[name], "Invalid tar member")
            bundle[name] = tar.extractfile(member).read()
            require(len(bundle[name]) == member.size, "Truncated tar member")
            data_end = member.offset_data + member.size
            end = (data_end + 511) // 512 * 512
            require(not any(archive[data_end:end]), "Invalid tar member padding")
    require(set(bundle) == set(limits), "Missing tar members")
    require(len(archive) - end >= 1024 and not any(archive[end:]), "Invalid tar trailer")
    payload = bundle[binary]
    require(len(payload) >= 64 and payload[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HHI", payload, 16) in ((2, 183, 1), (3, 183, 1)),
            "Invalid AArch64 application executable")
    version = entry["version"]
    marker = f"\nCZAPP-METADATA={app} {PROTOCOL} {version}\n".encode("ascii")
    require(payload.endswith(marker), "Executable identity differs from catalogue")
    manifest = (f"cardputer-zero-app-v1\nid={app}\nprotocol={PROTOCOL}\nversion={version}\n"
                f"target={TARGET}\nsha256={digest(payload)}\n").encode("ascii")
    require(bundle[binary + ".manifest"] == manifest, "Application manifest differs from catalogue")
    require(ed25519.verify(manifest, bundle[binary + ".manifest.sig"], release_key),
            "Invalid application manifest signature")
    return bundle


def release_redirect(url):
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.netloc in RELEASE_HOSTS and not parts.fragment


class ReleaseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(release_redirect(newurl), "Unexpected GitHub asset redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_asset(entry):
    validate_entry(entry)
    with build_opener(ReleaseRedirects()).open(entry["url"], timeout=20) as response:
        require(response.status == 200, "Expected a complete release response")
        return response.read(entry["size"] + 1)


def atomic_write(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as out:
        staged = Path(out.name)
        try:
            with out:
                out.write(raw)
                os.fchmod(out.fileno(), 0o644)
                out.flush()
                os.fsync(out.fileno())
            os.replace(staged, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            staged.unlink(missing_ok=True)


def seed_from(path):
    path = path.resolve(strict=True)
    require(not path.is_relative_to(ROOT), "Keep the catalogue signing seed outside the repository")
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Signing seed must be a private regular file owned by the signer")
    return read_bounded(path, 32)


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    check = commands.add_parser("check")
    check.add_argument("--release-public", type=Path)
    build = commands.add_parser("build")
    publish = commands.add_parser("sign")
    for command in (check, build, publish):
        command.add_argument("--apps", type=Path, default=ROOT / "apps")
    for command in (build, publish):
        command.add_argument("--revision", required=True, type=int)
        command.add_argument("--issued", required=True)
        command.add_argument("--expires", required=True)
    publish.add_argument("--after-revision", required=True, type=int)
    publish.add_argument("--seed", required=True, type=Path)
    publish.add_argument("--release-public", type=Path)
    publish.add_argument("--output", required=True, type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("envelope", type=Path)
    verify.add_argument("--public", required=True, type=Path)
    verify.add_argument("--now")
    verify.add_argument("--floor", type=int, default=0)
    verify.add_argument("--previous-digest")
    verify.add_argument("--browse", action="store_true")
    args = parser.parse_args()
    if args.action in ("check", "sign"):
        if args.action == "check":
            apps = entries_from(args.apps)
        else:
            require(integer(args.after_revision, 0, MAX_REVISION) and args.revision > args.after_revision,
                    "Revision must increase beyond the last published revision")
            payload = payload_bytes(args.apps, args.revision, args.issued, args.expires)
            # Sign and validate those exact entries even if source files change during download.
            apps = load_json(payload)["apps"]
            seed = seed_from(args.seed)
            public, _ = ed25519.keypair(seed)
        if apps and (args.action == "sign" or args.release_public is not None):
            require(args.release_public is not None, "Supply the Shell app release public key")
            release = read_bounded(args.release_public, 32)
            require(len(release) == 32, "Expected a raw Shell app release public key")
            if args.action == "sign":
                require(release != public, "Catalogue and app release keys must be distinct")
            for entry in apps:
                asset_files(entry, download_asset(entry), release)
        if args.action == "check":
            print(f"Validated {len(apps)} app source entries")
            return
        signed = envelope(payload, seed)
        verify_envelope(signed, public, now=datetime.now(timezone.utc))
        atomic_write(args.output, signed)
        print(f"revision={args.revision} payload_sha256={digest(payload)} envelope_sha256={digest(signed)}")
    elif args.action == "build":
        sys.stdout.buffer.write(payload_bytes(args.apps, args.revision, args.issued, args.expires))
    else:
        now = timestamp(args.now) if args.now else datetime.now(timezone.utc)
        data, state = verify_envelope(read_bounded(args.envelope, MAX_ENVELOPE),
                                      read_bounded(args.public, 32), now=now, floor=args.floor,
                                      previous_digest=args.previous_digest, browse=args.browse)
        print(json_bytes(dict(catalogue=data, state=state)).decode("ascii"), end="")


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, OSError, EOFError, RuntimeError, tarfile.TarError, RecursionError) as error:
        sys.exit(f"catalogue: {error}")
