#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only release artifact inventory and manifest audit (Python 3.9+)."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import threading
import zipfile
import stat
import sys
from pathlib import Path
from contract_checks import (Unverified, InvalidFormat, NEW_FORMATS, detect, extended, parse_contract, evaluate)
from ci_reports import markdown, junit

FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,239}\Z")
HASH = re.compile(r"[0-9a-fA-F]{64}\Z")
FORMATS = {"auto", "raw", "apt", "deb", "snap", "rpm", "zip", "tar", "wheel", "android-apk", "jar", "appx"} | NEW_FORMATS
MAX_ARCHIVE_BYTES = 2 * 1024**3
MAX_MEMBERS = 100_000

def format_for(name):
    suffixes = [(".tar.gz","tar"),(".tar.bz2","tar"),(".tar.xz","tar"),(".tgz","tar"),
                (".tbz2","tar"),(".txz","tar"),(".tar","tar"),(".deb","deb"),
                (".udeb","deb"),(".snap","snap"),(".rpm","rpm"),(".whl","wheel"),
                (".apk","android-apk"),(".msi","msi"),(".appimage","appimage"),(".pkg","pkg"),(".dmg","dmg"),(".jar","jar"),(".appx","appx"),(".msix","appx"),(".zip","zip")]
    lower = name.lower()
    return next((kind for ext,kind in suffixes if lower.endswith(ext)), None)


def native(tool, args, capture=False):
    exe = shutil.which(tool)
    if not exe:
        raise Unverified(f"Missing validator: {tool}")
    # No shell, installation, package scripts, extraction or credentials.
    command = [exe, *args]
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        if not capture:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=60, env=env)
            if result.returncode != 0:
                raise InvalidFormat(f"{tool} returned exit {result.returncode}")
            return b""
        # Metadata output is capped. Kill on timeout/oversize, never unbounded capture.
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=env)
        parts = []
        overflow = []
        errors = []
        def reader():
            total = 0
            try:
                while True:
                    chunk = proc.stdout.read(8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 1024 * 1024:
                        overflow.append(True)
                        proc.kill()
                        break
                    parts.append(chunk)
            except OSError as exc:
                errors.append(exc)
        worker = threading.Thread(target=reader, daemon=True)
        worker.start()
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            worker.join(timeout=2)
            if not worker.is_alive():
                proc.stdout.close()
            raise Unverified(f"{tool} timed out")
        worker.join(timeout=2)
        if not worker.is_alive():
            proc.stdout.close()
        if worker.is_alive() or overflow or errors:
            raise Unverified(f"{tool} metadata output exceeded limits or could not be read")
        if proc.returncode != 0:
            raise InvalidFormat(f"{tool} returned exit {proc.returncode}")
        return b"".join(parts)
    except subprocess.TimeoutExpired:
        raise Unverified(f"{tool} timed out")
    except OSError as exc:
        raise Unverified(f"{tool} unavailable: {exc}")

def zip_check(path, kind):
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            if not infos:
                raise InvalidFormat("empty ZIP archive")
            if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_ARCHIVE_BYTES:
                raise Unverified("ZIP exceeds member or decompressed byte limit")
            names = {i.filename for i in infos}
            if len(names) != len(infos):
                raise InvalidFormat("duplicate ZIP member names")
            if any(i.flag_bits & 1 for i in infos):
                raise Unverified("encrypted ZIP members are not checked")
            if kind == "wheel":
                # Required wheel metadata must belong to one dist-info directory.
                metadata = {n.rsplit("/",1)[0] for n in names if n.endswith(".dist-info/METADATA")}
                if len(metadata) != 1:
                    raise InvalidFormat("wheel must contain one dist-info/METADATA")
                prefix = next(iter(metadata))
                if not all(prefix + "/" + n in names for n in ("WHEEL","RECORD")):
                    raise InvalidFormat("missing wheel WHEEL or RECORD metadata")
            elif kind == "android-apk" and "AndroidManifest.xml" not in names:
                raise InvalidFormat("AndroidManifest.xml missing")
            elif kind == "appx" and not {"AppxManifest.xml","[Content_Types].xml","AppxBlockMap.xml"} <= names:
                raise InvalidFormat("APPX/MSIX manifest, content types or block map missing")
            # CRC/readability of every entry, without extraction.
            total = 0
            for info in infos:
                with z.open(info) as member:
                    while True:
                        block = member.read(1024 * 1024)
                        if not block: break
                        total += len(block)
                        if total > MAX_ARCHIVE_BYTES:
                            raise Unverified("ZIP read limit exceeded")
    except NotImplementedError as exc:
        raise Unverified(f"ZIP compression unavailable: {exc}")
    except (zipfile.BadZipFile, EOFError, RuntimeError, OSError) as exc:
        raise InvalidFormat(f"ZIP parse/CRC check failed: {exc}")
    return "ZIP members readable; CRC checked" + ("; expected metadata entries present" if kind in {"wheel","android-apk","appx"} else "")

def tar_check(path):
    count = total = 0
    try:
        with tarfile.open(path, "r|*") as archive:
            for member in archive:
                count += 1
                if count > MAX_MEMBERS:
                    raise Unverified("TAR member limit exceeded")
                if member.isfile():
                    total += member.size
                    if total > MAX_ARCHIVE_BYTES:
                        raise Unverified("TAR decompressed byte limit exceeded")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise InvalidFormat("TAR regular member unreadable")
                    with stream:
                        read = 0
                        while True:
                            block = stream.read(1024 * 1024)
                            if not block: break
                            read += len(block)
                    if read != member.size:
                        raise InvalidFormat("truncated TAR member")
        if not count:
            raise InvalidFormat("empty TAR archive")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise InvalidFormat(f"TAR parse failed: {exc}")
    return "TAR headers and regular member data readable (no extraction)"

def check_format(path, kind):
    if kind == "raw":
        return "not_requested", "Size and hash only; no package format check"
    if kind == "auto":
        kind = detect(path,kind) or format_for(path.name)
        if kind is None:
            return "unverified", "Unknown format; select a supported type or explicitly raw"
    try:
        absolute = str(path.absolute())
        if kind in {"deb","apt"}:
            meta = native("dpkg-deb", ["--field", absolute, "Package", "Version", "Architecture"], True)
            if not all(re.search(rb"(?m)^"+label+rb":\s*\S",meta) for label in (b"Package",b"Version",b"Architecture")):
                raise InvalidFormat("missing Debian Package, Version or Architecture")
            native("dpkg-deb", ["--contents", absolute])
            detail = "dpkg-deb control metadata and content listing readable"
        elif kind == "snap":
            native("unsquashfs", ["-s", absolute])
            meta = native("unsquashfs", ["-cat", absolute, "meta/snap.yaml"], True)
            # Deliberately conservative: verify canonical top-level fields, not full YAML schema.
            if not all(re.search(rb"(?m)^"+label+rb":[ \t]*[^#\s]",meta) for label in (b"name",b"version")):
                raise Unverified("Snap metadata does not expose canonical name/version; manual YAML review required")
            detail = "SquashFS superblock and meta/snap.yaml name/version readable"
        elif kind == "rpm":
            meta = native("rpm", ["-qp", "--queryformat", "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n", absolute], True)
            fields = meta.decode("utf-8",errors="replace").splitlines()
            if len(fields)!=4 or any(not field.strip() or field=="(none)" for field in fields):
                raise InvalidFormat("missing RPM name, version, release or architecture")
            native("rpmkeys", ["--checksig", "--nosignature", absolute])
            detail = "RPM metadata and package digest check passed (not signature verification)"
        elif kind in NEW_FORMATS:
            _, _, detail = extended(path,kind,native)
        elif kind in {"zip","wheel","android-apk","jar","appx"}:
            detail = zip_check(path,kind)
        elif kind == "tar":
            detail = tar_check(path)
        else:
            raise Unverified("unsupported validator")
        return "pass", detail
    except InvalidFormat as exc:
        return "fail", str(exc)
    except Unverified as exc:
        return "unverified", str(exc)


def manifest_entries(manifest):
    if not isinstance(manifest, dict) or type(manifest.get("version")) is not int or manifest["version"] != 1:
        raise ValueError("manifest must have version 1")
    if not isinstance(manifest.get("release"), str) or not manifest["release"].strip():
        raise ValueError("release label is required")
    artifacts = manifest.get("artifacts", [])
    optional = manifest.get("optional_artifacts", [])
    if not isinstance(artifacts,list) or not isinstance(optional,list) or not (artifacts or optional):
        raise ValueError("artifacts and optional_artifacts must be lists with at least one total entry")
    entries = {}
    folded = set()
    for item, default_required in [(item, True) for item in artifacts] + [(item, False) for item in optional]:
        if not isinstance(item, dict):
            raise ValueError("artifact must be an object")
        name = item.get("name")
        if not isinstance(name, str) or not FILENAME.fullmatch(name) or name.endswith("."):
            raise ValueError(f"invalid flat artifact filename: {name!r}")
        if name.casefold() in folded:
            raise ValueError(f"duplicate or case-conflicting artifact: {name}")
        folded.add(name.casefold())
        size = item.get("min_bytes", 1)
        if type(size) is not int or size < 1:
            raise ValueError(f"{name}: min_bytes must be a positive integer")
        h = item.get("sha256")
        if h is not None and (not isinstance(h, str) or not HASH.fullmatch(h)):
            raise ValueError(f"{name}: invalid sha256")
        required = item.get("required", default_required)
        if not default_required and required is not False:
            raise ValueError(f"{name}: optional_artifacts cannot be required")
        if type(required) is not bool:
            raise ValueError(f"{name}: required must be boolean")
        kind = item.get("format", "auto")
        if not isinstance(kind, str) or kind not in FORMATS:
            raise ValueError(f"{name}: unsupported format {kind!r}")
        meta, payload = parse_contract(item)
        entries[name] = (size, h.lower() if h is not None else None, required, kind, meta, payload)
    return entries

def read_digest(path, initial):
    # Never open a symbolic link when the platform supports O_NOFOLLOW.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != (initial.st_dev, initial.st_ino):
            raise OSError("file changed during inspection")
        h = hashlib.sha256()
        while True:
            buf = os.read(fd, 1024 * 1024)
            if not buf: break
            h.update(buf)
        after = os.fstat(fd)
        latest = path.lstat()
        def signature(st):
            return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if not (signature(before) == signature(after) == signature(latest) == signature(initial)):
            raise OSError("file changed while hashing")
        return h.hexdigest()
    finally:
        os.close(fd)

def audit(manifest, directory, allow_extra=False):
    expected = manifest_entries(manifest)
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("artifact directory must be an existing non-symlink directory")
    names = {p.name: p for p in directory.iterdir()}
    issues = []
    records = []
    for name,(minimum, wanted, required, kind, meta, payload) in sorted(expected.items()):
        record = {"name":name, "required":required, "format":kind, "format_detected":format_for(name) if kind=="auto" else kind, "format_status":"not_checked", "format_detail":None, "bytes":None, "sha256":None, "hash_verified":False, "status":"ok", "metadata_status":"not_checked", "payload_status":"not_checked"}
        if name not in names:
            if required:
                issues.append({"kind":"missing","name":name})
                record["status"]="missing"
            else:
                record["status"]="optional_missing"
        else:
            p=names[name]
            try:
                st=p.lstat()
                if not stat.S_ISREG(st.st_mode):
                    issues.append({"kind":"not_regular_file","name":name})
                    record["status"]="invalid"
                else:
                    record["bytes"]=st.st_size
                    if st.st_size < minimum:
                        issues.append({"kind":"too_small","name":name,"minimum":minimum,"actual":st.st_size})
                        record["status"]="invalid"
                    actual=read_digest(p,st)
                    record["sha256"]=actual
                    if wanted is not None and actual != wanted:
                        issues.append({"kind":"sha256_mismatch","name":name,"expected":wanted,"actual":actual})
                        record["status"]="invalid"
                    elif wanted is not None:
                        record["hash_verified"]=True
                    status, detail = check_format(p,kind)
                    record["format_status"] = status
                    record["format_detail"] = detail
                    record["format_detected"] = (detect(p,kind) or format_for(name)) if kind=="auto" else kind
                    if status in {"pass","not_requested"}:
                        contract = evaluate(p,record["format_detected"],native,meta,payload)
                        record.update(contract)
                        for field in ("metadata","payload"):
                            state=contract[field+"_status"]
                            if state in {"fail","unverified"}:
                                issues.append({"kind":field+"_"+state,"name":name,"checks":contract[field+"_checks"],"detail":contract.get("contract_detail")})
                                record["status"]="invalid"
                    else:
                        record.update(metadata_status="not_checked",payload_status="not_checked")
                    if status in {"fail","unverified"}:
                        issues.append({"kind":"format_"+status,"name":name,"detail":detail})
                        record["status"]="invalid"
                    # Report file changes after the additional validation pass.
                    latest = p.lstat()
                    if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) != (latest.st_dev,latest.st_ino,latest.st_size,latest.st_mtime_ns,latest.st_ctime_ns):
                        raise OSError("file changed during format check")
            except OSError as exc:
                issues.append({"kind":"unreadable_or_changed","name":name,"detail":str(exc)})
                record["status"]="invalid"
        records.append(record)
    # Strict by default. Extra entries are not opened, including directories/links.
    extras=sorted(set(names).difference(expected))
    for name in extras:
        if not allow_extra:
            issues.append({"kind":"unexpected_entry","name":name})
    groups={}
    for name in sorted(names):
        groups.setdefault(name.casefold(),[]).append(name)
    for group in groups.values():
        if len(group)>1:
            issues.append({"kind":"case_collision","names":group})
    return {"release":manifest["release"],"passed":not issues,"expected_count":len(expected),
            "present_count":sum(r["bytes"] is not None for r in records),
            "required_count":sum(r["required"] for r in records),
            "optional_missing_count":sum(r["status"]=="optional_missing" for r in records),
            "verified_hash_count":sum(r["hash_verified"] for r in records),
            "artifacts":records,"unexpected_entries":extras,"issues":issues}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("directory",type=Path)
    p.add_argument("--allow-extra",action="store_true",help="Report extras without failing; case collisions still fail")
    group=p.add_mutually_exclusive_group()
    group.add_argument("--json",action="store_true",help="Machine-readable report")
    group.add_argument("--markdown",action="store_true",help="Markdown release matrix")
    group.add_argument("--junit",action="store_true",help="JUnit XML for CI")
    args=p.parse_args()
    try:
        manifest=json.loads(args.manifest.read_text(encoding="utf-8"))
        result=audit(manifest,args.directory,args.allow_extra)
    except (ValueError,OSError,TypeError) as exc:
        print(f"Input error: {exc}",file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result,indent=2,ensure_ascii=True))
    elif args.markdown:
        print(markdown(result))
    elif args.junit:
        print(junit(result))
    else:
        print(f"{'PASS' if result['passed'] else 'FAIL'}: {result['release']}")
        print(f"Regular files found: {result['present_count']}/{result['expected_count']}; optional missing: {result['optional_missing_count']}; verified trusted hashes: {result['verified_hash_count']}")
        for r in result['artifacts']:
            print(f"  {r['status'].upper()} {r['name']} ({r['bytes']} bytes; sha256={r['sha256']}; match={'yes' if r['hash_verified'] else 'not verified'}; format={r['format_status']}; metadata={r['metadata_status']}; payload={r['payload_status']})")
            if r["format_detail"]: print("    "+r["format_detail"])
        for issue in result["issues"]:
            print("  " + json.dumps(issue,ensure_ascii=True))
        if args.allow_extra and result["unexpected_entries"]:
            print("Allowed extras: "+json.dumps(result["unexpected_entries"],ensure_ascii=True))
    return 0 if result["passed"] else 1

if __name__=="__main__": sys.exit(main())
