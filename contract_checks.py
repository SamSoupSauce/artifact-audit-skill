# SPDX-License-Identifier: MPL-2.0
"""Explicit read-only package contracts and extended format checks."""
import gzip
import re
import struct
import tarfile
import zipfile
import zlib
from email.parser import BytesParser
import xml.etree.ElementTree as ET

MAX_META = 1024 * 1024
MAX_BYTES = 2 * 1024**3
MAX_MEMBERS = 100_000
FIELDS = {"name", "version", "release", "os", "architecture"}
ARCH = {"amd64":"x86_64", "x64":"x86_64", "x86-64":"x86_64",
        "aarch64":"arm64", "i386":"x86", "i486":"x86", "i586":"x86",
        "i686":"x86", "x86":"x86", "x86_64":"x86_64", "arm64":"arm64"}
NEW_FORMATS = {"alpine-apk","msi","appimage","pkg","dmg"}

class Unverified(Exception):
    """The validator could not complete a requested check."""
class InvalidFormat(Exception):
    """The format checker found invalid structure."""

def normalized_path(value):
    """Normalize only ordinary root-relative names; reject ambiguity/traversal."""
    if not isinstance(value,str) or not value or len(value)>1024 or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError("invalid payload path")
    if "\\" in value or value.startswith("/") or re.match(r"^[A-Za-z]:",value):
        raise ValueError("payload paths must be POSIX root-relative")
    while value.startswith("./"):
        value=value[2:]
    value=value.rstrip("/")
    if value in {"","."}: return ""
    if any(p in {"",".",".."} for p in value.split("/")):
        raise ValueError("ambiguous or traversing payload path")
    return value

def parse_contract(item):
    meta=item.get("expected_metadata",{})
    if not isinstance(meta,dict) or set(meta)-FIELDS:
        raise ValueError("expected_metadata must map name/version/release/os/architecture to strings")
    for value in meta.values():
        if not isinstance(value,str) or not value.strip() or len(value)>256 or any(ord(c)<32 for c in value):
            raise ValueError("metadata expectations must be short nonempty strings")
    payload={}
    for field in ("required_files","forbidden_files"):
        values=item.get(field,[])
        if not isinstance(values,list) or len(values)>1000:
            raise ValueError(field+" must be a list of at most 1000 literal paths")
        paths=[normalized_path(v) for v in values]
        if "" in paths or len(paths)!=len(set(paths)):
            raise ValueError(field+" has empty or repeated paths")
        payload[field]=paths
    if set(payload["required_files"]) & set(payload["forbidden_files"]):
        raise ValueError("required_files and forbidden_files overlap")
    return meta,payload

def detect(path,kind):
    if kind!="auto": return kind
    if path.name.lower().endswith(".apk"):
        with path.open("rb") as f: head=f.read(4)
        if head.startswith(b"\x1f\x8b") or head.startswith(b"ADB"):
            return "alpine-apk"
        return "android-apk"
    return None

def text(data):
    try: return data.decode("utf-8")
    except UnicodeDecodeError as e: raise Unverified("metadata or listing is not UTF-8") from e

def colon_fields(data):
    return dict((k.lower(),v.strip()) for k,v in re.findall(r"(?m)^([A-Za-z][A-Za-z0-9_-]*):[ \t]*(.+)$",text(data)))

def small_zip(z,name):
    info=z.getinfo(name)
    if info.file_size>MAX_META: raise Unverified("metadata entry exceeds limit")
    return z.read(info)

def put_file(inventory,name,regular):
    try: key=normalized_path(name)
    except ValueError as e: raise InvalidFormat(str(e)) from e
    if key:
        if key in inventory: raise InvalidFormat("duplicate normalized payload path: "+key)
        if len(inventory)>=MAX_MEMBERS: raise Unverified("inventory member limit exceeded")
        inventory[key]=regular

def zip_inventory(path,kind,want_meta,want_files,native):
    meta={}
    inventory={} if want_files else None
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        if len(infos)>MAX_MEMBERS: raise Unverified("ZIP inventory limit exceeded")
        if want_files:
            for info in infos:
                mode=(info.external_attr>>16)&0o170000
                put_file(inventory,info.filename,not info.is_dir() and mode in (0,0o100000))
        if not want_meta: return meta,inventory
        if kind=="wheel":
            files=[i.filename for i in infos if i.filename.endswith(".dist-info/METADATA")]
            if len(files)!=1: raise InvalidFormat("wheel metadata not unique")
            msg=BytesParser().parsebytes(small_zip(z,files[0]),headersonly=True)
            for field,key in (("Name","name"),("Version","version")):
                if msg.get(field): meta[key]=str(msg[field])
            tags=BytesParser().parsebytes(small_zip(z,files[0].rsplit("/",1)[0]+"/WHEEL"),headersonly=True).get_all("Tag",[])
            arches=[]; systems=[]
            for tag in tags:
                platform=tag.rsplit("-",1)[-1]
                if platform=="any": systems.append("any"); arches.append("any")
                elif platform.startswith("win"):
                    systems.append("windows")
                    arches.append({"win32":"x86","win_amd64":"x86_64","win_arm64":"arm64"}.get(platform,"unknown"))
                elif platform.startswith(("linux","manylinux","musllinux","macosx")):
                    systems.append("macos" if platform.startswith("macosx") else "linux")
                    match=re.search(r"_(x86_64|aarch64|arm64|i686|armv7l|ppc64le|s390x|riscv64|universal2)$",platform)
                    arches.append(match.group(1) if match else "unknown")
            if tags and len(systems)==len(tags): meta["os"]=sorted(set(systems))
            if tags and len(arches)==len(tags) and "unknown" not in arches: meta["architecture"]=sorted(set(arches))
        elif kind=="appx":
            raw=small_zip(z,"AppxManifest.xml")
            if re.search(br"<!DOCTYPE|<!ENTITY",raw,re.I): raise InvalidFormat("unsafe XML declaration")
            try: root=ET.fromstring(raw)
            except ET.ParseError as e: raise InvalidFormat("unreadable AppxManifest.xml") from e
            node=next((n for n in list(root) if n.tag.split("}")[-1]=="Identity"),None)
            if node is not None:
                for attr,key in (("Name","name"),("Version","version"),("ProcessorArchitecture","architecture")):
                    if node.get(attr): meta[key]=node.get(attr)
            meta["os"]="windows"
        elif kind=="android-apk":
            meta["os"]="android"
            try:
                output=text(native("aapt",["dump","badging",str(path.absolute())],True))
            except Unverified: return meta,inventory
            for field,key in (("name","name"),("versionName","version")):
                m=re.search(r"(?m)^package:.*?\b"+field+r"='([^']+)'",output)
                if m: meta[key]=m.group(1)
            m=re.search(r"(?m)^native-code:(.*)$",output)
            if m: meta["architecture"]=re.findall(r"'([^']+)'",m.group(1))
    return meta,inventory

class Bounded:
    def __init__(self, stream): self.stream=stream; self.total=0
    def read(self,n=-1):
        if n<0: n=MAX_BYTES-self.total+1
        block=self.stream.read(min(n, MAX_BYTES-self.total+1))
        self.total+=len(block)
        if self.total>MAX_BYTES: raise Unverified("decompressed stream limit exceeded")
        return block

class StrictTarInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        try: return super().fromtarfile(archive)
        except (tarfile.InvalidHeaderError,tarfile.TruncatedHeaderError) as e:
            raise tarfile.SubsequentHeaderError(str(e)) from e

def tar_inventory(path,alpine=False):
    meta={}; inventory={}; count=0
    try:
        if alpine:
            with path.open("rb") as f:
                prefix=f.read(4)
            if prefix.startswith(b"ADB"): raise Unverified("Alpine APK v3 ADB not supported")
            if not prefix.startswith(b"\x1f\x8b"): raise InvalidFormat("APK v2 must have gzip streams")
            stream=gzip.open(path,"rb")
        else:
            stream=path.open("rb")
        with stream:
            limited=Bounded(stream)
            mode="r|" if alpine else "r|*"
            with tarfile.open(fileobj=limited,mode=mode,ignore_zeros=alpine,tarinfo=StrictTarInfo) as t:
                payload_bytes=0
                for member in t:
                    count+=1
                    if count>MAX_MEMBERS: raise Unverified("TAR inventory limit exceeded")
                    put_file(inventory,member.name,member.isfile())
                    if member.isfile():
                        payload_bytes+=member.size
                        if payload_bytes>MAX_BYTES: raise Unverified("member data limit exceeded")
                        f=t.extractfile(member)
                        if f is None: raise InvalidFormat("unreadable TAR member")
                        with f:
                            if alpine and normalized_path(member.name)==".PKGINFO":
                                if member.size>MAX_META: raise Unverified(".PKGINFO exceeds limit")
                                fields=dict(re.findall(r"(?m)^([a-z]+) = ([^\n]+)$",text(f.read())))
                                for key,label in (("pkgname","name"),("pkgver","version"),("arch","architecture")):
                                    if fields.get(key): meta[label]=fields[key].strip()
                            else:
                                read=0
                                while True:
                                    block=f.read(1024*1024)
                                    if not block: break
                                    read+=len(block)
                                if read!=member.size: raise InvalidFormat("truncated TAR file")
            if alpine:
                while limited.read(1024*1024): pass  # Finish gzip integrity checks.
    except (tarfile.TarError,EOFError,OSError,zlib.error) as e: raise InvalidFormat("archive parse/read failed: "+str(e)) from e
    if not count: raise InvalidFormat("empty archive")
    if alpine:
        if not {"name","version","architecture"}<=meta.keys():
            raise InvalidFormat("Alpine APK .PKGINFO missing name/version/architecture")
        meta["os"]="linux"
        inventory={k:v for k,v in inventory.items() if k not in {".PKGINFO",".INSTALL",".pre-install",".post-install",".pre-upgrade",".post-upgrade",".pre-deinstall",".post-deinstall",".trigger"} and not k.startswith(".SIGN.")}
        if not inventory: raise InvalidFormat("Alpine APK payload missing")
    return meta,inventory

# Fixed-format C-locale listing. A line we cannot parse is unverified, never silently skipped.
LONG_LIST=re.compile(r"^([dlcbps-])[-rwxStTs]{9}\s+\S+\s+\d+(?:,\s*\d+)?\s+\d{4}-\d\d-\d\d\s+\d\d:\d\d(?::\d\d)?\s+(.*)$")
def long_inventory(data,prefix=""):
    inventory={}
    for line in text(data).splitlines():
        if not line.strip(): continue
        m=LONG_LIST.match(line)
        if not m: raise Unverified("unrecognized native file-list line")
        kind,name=m.groups()
        if kind=="l": name=name.split(" -> ",1)[0]
        if prefix:
            if name==prefix.rstrip("/"): continue
            if not name.startswith(prefix): raise Unverified("unexpected listing prefix")
            name=name[len(prefix):]
        put_file(inventory,name,kind=="-")
    return inventory

def squash_inventory(path,native,offset=None):
    args=["-ll"]
    if offset is not None: args+=["-o",str(offset)]
    return long_inventory(native("unsquashfs",args+[str(path.absolute())],True),"squashfs-root/")

def elf_appimage(path,native):
    with path.open("rb") as f:
        head=f.read(64); size=path.stat().st_size
        if len(head)<52 or head[:4]!=b"\x7fELF" or head[8:10]!=b"AI": raise InvalidFormat("missing AppImage ELF marker")
        if head[10]!=2: raise Unverified("only Type 2 AppImage supported")
        endian={1:"<",2:">"}.get(head[5]); cls=head[4]
        if not endian or cls not in (1,2): raise InvalidFormat("invalid ELF class/byte order")
        fmt=endian+("16sHHIIIIIHHHHHH" if cls==1 else "16sHHIQQQIHHHHHH")
        if len(head)<struct.calcsize(fmt): raise InvalidFormat("truncated ELF header")
        fields=struct.unpack_from(fmt,head)
        machine=fields[2]; shoff=fields[6]; entsize=fields[11]; count=fields[12]
        sfmt=endian+("IIIIIIIIII" if cls==1 else "IIQQQQIIQQ")
        if count==0: raise Unverified("extended or absent ELF section table")
        table_end=shoff+entsize*count
        if shoff<struct.calcsize(fmt) or entsize<struct.calcsize(sfmt) or table_end>=size:
            raise InvalidFormat("ELF section table outside file")
        f.seek(shoff+entsize*(count-1)); section=struct.unpack(sfmt,f.read(struct.calcsize(sfmt)))
        if section[1]==8: end=table_end  # SHT_NOBITS contributes no on-disk bytes
        else: end=max(table_end,section[4]+section[5])
        if end+96>size: raise InvalidFormat("embedded filesystem offset outside file")
        f.seek(end)
        if f.read(4)!=b"hsqs": raise InvalidFormat("expected SquashFS superblock at ELF payload boundary")
    native("unsquashfs",["-s","-o",str(end),str(path.absolute())])
    inventory=squash_inventory(path,native,end)
    if "AppRun" not in inventory: raise InvalidFormat("AppImage AppRun missing")
    meta={"os":"linux"}
    cpu={3:"x86",40:"arm",62:"x86_64",183:"arm64",243:"riscv64"}.get(machine)
    if cpu: meta["architecture"]=cpu
    return meta,inventory

def msi_metadata(path,native):
    absolute=str(path.absolute())
    tables=set(text(native("msiinfo",["tables",absolute],True)).split())
    if "Property" not in tables: raise InvalidFormat("MSI Property table missing")
    lines=text(native("msiinfo",["export",absolute,"Property"],True)).splitlines()
    values={}
    for line in lines:
        cells=line.split("\t",1)
        if len(cells)==2: values[cells[0]]=cells[1]
    if not values.get("ProductName") or not values.get("ProductVersion"):
        raise InvalidFormat("MSI ProductName/ProductVersion missing")
    meta={"name":values["ProductName"],"version":values["ProductVersion"],"os":"windows"}
    try: summary=text(native("msiinfo",["suminfo",absolute],True))
    except Unverified: return meta
    m=re.search(r"(?mi)^Template:\s*([^;\n]+)",summary)
    if m:
        cpu={"intel":"x86","x64":"x86_64","intel64":"ia64","arm":"arm","arm64":"arm64"}.get(m.group(1).strip().lower())
        if cpu: meta["architecture"]=cpu
    return meta

def extended(path,kind,native,want_files=False):
    absolute=str(path.absolute())
    if kind=="alpine-apk":
        meta,files=tar_inventory(path,True)
        return meta,files,"Alpine APK v2 gzip/TAR streams, .PKGINFO and payload readable"
    if kind=="appimage":
        meta,files=elf_appimage(path,native)
        return meta,files,"Type 2 ELF header and embedded SquashFS listing with AppRun"
    if kind=="msi":
        meta=msi_metadata(path,native)
        files=None
        if want_files:
            files={}
            for line in text(native("msiextract",["-l",absolute],True)).splitlines():
                if line.strip(): put_file(files,line,True)
        return meta,files,"MSI database Property table readable (no installation)"
    if kind=="pkg":
        listing=text(native("xar",["-tf",absolute],True)).splitlines()
        names=set(listing)
        if not ("Distribution" in names or {"PackageInfo","Payload"}<=names):
            raise InvalidFormat("XAR layout lacks expected flat PKG metadata")
        return {"os":"macos"},None,"Flat XAR PKG table and expected container entries readable"
    if kind=="dmg":
        native("hdiutil",["imageinfo",absolute])
        native("hdiutil",["verify",absolute])
        return {"os":"macos"},None,"hdiutil imageinfo and verify succeeded (no mounting)"
    raise Unverified("unsupported extended format")

def inspect(path,kind,native,want_meta,want_files):
    absolute=str(path.absolute())
    meta={}; files=None
    if kind in NEW_FORMATS:
        meta,files,_=extended(path,kind,native,want_files)
    elif kind in {"zip","wheel","appx","android-apk","jar"}:
        meta,files=zip_inventory(path,kind,want_meta,want_files,native)
    elif kind=="tar" and want_files:
        meta,files=tar_inventory(path)
    elif kind in {"apt","deb"}:
        if want_meta:
            vals=colon_fields(native("dpkg-deb",["--field",absolute,"Package","Version","Architecture"],True))
            meta={key:vals[label] for label,key in (("package","name"),("version","version"),("architecture","architecture")) if label in vals}
            meta["os"]="linux"
        if want_files: files=long_inventory(native("dpkg-deb",["--contents",absolute],True))
    elif kind=="snap":
        if want_meta:
            data=text(native("unsquashfs",["-cat",absolute,"meta/snap.yaml"],True))
            meta={"os":"linux"}
            for key in ("name","version"):
                m=re.search(r"(?m)^"+key+r":[ \t]*([A-Za-z0-9._+\-]+|'[^'\n]+'|\"[^\"\n]+\")[ \t]*(?:#.*)?$",data)
                if m: meta[key]=m.group(1).strip("'\"")
            m=re.search(r"(?m)^architectures:[ \t]*\[([A-Za-z0-9_, \-]+)\]",data)
            if m: meta["architecture"]=[a.strip() for a in m.group(1).split(",")]
        if want_files: files=squash_inventory(path,native)
    elif kind=="rpm":
        if want_meta:
            values=text(native("rpm",["-qp","--queryformat","%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",absolute],True)).splitlines()
            if len(values)==4: meta=dict(zip(("name","version","release","architecture"),values)); meta["os"]="linux"
        if want_files:
            files={}
            data=text(native("rpm",["-qp","--queryformat","[%{FILEMODES:perms} %{FILENAMES}\n]",absolute],True))
            for line in data.splitlines():
                mode,sep,name=line.partition(" ")
                if not sep or not name.startswith("/"): raise Unverified("unrecognized RPM listing")
                put_file(files,name.lstrip("/"),mode.startswith("-"))
    return meta,files

def compare(field,expected,actual):
    actual=actual if isinstance(actual,list) else [actual]
    if field=="architecture":
        norm=lambda v: ARCH.get(v.lower(),v.lower())
        return norm(expected) in [norm(v) for v in actual]
    if field=="os": return expected.lower() in [v.lower() for v in actual]
    return expected in actual

def evaluate(path,kind,native,expected,payload):
    want_files=any(payload.values()); want_meta=bool(expected)
    result={"metadata_status":"not_requested","metadata":{},"metadata_checks":[],
            "payload_status":"not_requested","payload_checks":[]}
    if not (want_meta or want_files): return result
    try: meta,files=inspect(path,kind,native,want_meta,want_files)
    except (Unverified,InvalidFormat,OSError,ValueError,zipfile.BadZipFile,KeyError) as e:
        result["metadata_status"]="unverified" if want_meta else "not_requested"
        result["payload_status"]="unverified" if want_files else "not_requested"
        result["contract_detail"]=str(e)
        return result
    result["metadata"]=meta
    if want_meta:
        for field,expected_value in sorted(expected.items()):
            actual=meta.get(field)
            status="unverified" if actual is None else ("pass" if compare(field,expected_value,actual) else "fail")
            result["metadata_checks"].append({"field":field,"expected":expected_value,"actual":actual,"status":status})
        statuses={v["status"] for v in result["metadata_checks"]}
        result["metadata_status"]="fail" if "fail" in statuses else ("unverified" if "unverified" in statuses else "pass")
    if want_files:
        for field,paths in payload.items():
            for name in paths:
                if files is None: status="unverified"
                elif field=="required_files": status="pass" if files.get(name) is True else "fail"
                else: status="fail" if name in files else "pass"
                result["payload_checks"].append({"rule":field,"path":name,"status":status})
        statuses={v["status"] for v in result["payload_checks"]}
        result["payload_status"]="fail" if "fail" in statuses else ("unverified" if "unverified" in statuses else "pass")
    return result
