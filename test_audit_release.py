# SPDX-License-Identifier: MPL-2.0
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import io
import shutil
import tarfile
import zipfile
from unittest.mock import patch
import tempfile
import unittest
from audit_release import audit, manifest_entries, check_format, format_for, Unverified

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.directory=self.root/"dist"; self.directory.mkdir()
        self.a=self.directory/"app-linux-x64.tar.gz"
        self.b=self.directory/"app-win-arm64.zip"
        self.a.write_bytes(b"fake-linux")
        self.b.write_bytes(b"fake-windows")
        self.manifest={"version":1,"release":"synthetic test","artifacts":[
            {"name":self.a.name,"format":"raw","min_bytes":4,"sha256":hashlib.sha256(self.a.read_bytes()).hexdigest()},
            {"name":self.b.name,"format":"raw","min_bytes":4}]}
    def tearDown(self): self.temp.cleanup()
    def result(self, **kwargs): return audit(self.manifest,self.directory,**kwargs)
    def kinds(self, **kwargs): return [x["kind"] for x in self.result(**kwargs)["issues"]]
    def test_pass(self):
        r=self.result()
        self.assertTrue(r["passed"])
        self.assertEqual(r["verified_hash_count"],1)
        self.assertEqual(r["present_count"],2)
    def test_missing(self):
        self.b.unlink()
        self.assertIn("missing",self.kinds())
    def test_empty(self):
        self.b.write_bytes(b"")
        self.assertIn("too_small",self.kinds())
    def test_hash(self):
        self.a.write_bytes(b"changed")
        self.assertIn("sha256_mismatch",self.kinds())
    def test_extra(self):
        (self.directory/"unexpected.txt").write_text("extra")
        self.assertIn("unexpected_entry",self.kinds())
        self.assertTrue(self.result(allow_extra=True)["passed"])
    def test_dir(self):
        self.b.unlink(); self.b.mkdir()
        self.assertIn("not_regular_file",self.kinds())
    def test_symlink(self):
        self.b.unlink()
        try: self.b.symlink_to(self.a)
        except (OSError,NotImplementedError): self.skipTest("symlinks unavailable")
        self.assertIn("not_regular_file",self.kinds())
    def test_case_collision(self):
        p=self.directory/self.b.name.upper()
        if p.exists(): self.skipTest("case-insensitive filesystem")
        p.write_bytes(b"extra")
        self.assertIn("case_collision",self.kinds(allow_extra=True))
    def test_reject_traversal(self):
        self.manifest["artifacts"][1]["name"]="../secret"
        with self.assertRaisesRegex(ValueError,"filename"): manifest_entries(self.manifest)
    def test_duplicate(self):
        self.manifest["artifacts"][1]["name"]=self.a.name.upper()
        with self.assertRaisesRegex(ValueError,"duplicate"): manifest_entries(self.manifest)
    def test_invalid_manifest(self):
        for key,value in [("sha256","abc"),("min_bytes",0),("min_bytes",True)]:
            m=copy.deepcopy(self.manifest);m["artifacts"][0][key]=value
            with self.assertRaises(ValueError): manifest_entries(m)
    def test_cli(self):
        script=Path(__file__).with_name("audit_release.py")
        p=self.root/"manifest.json"
        def run():
            p.write_text(json.dumps(self.manifest))
            return subprocess.run([sys.executable,str(script),str(p),str(self.directory),"--json"],capture_output=True,text=True)
        r=run();self.assertEqual(r.returncode,0);self.assertTrue(json.loads(r.stdout)["passed"])
        self.b.unlink();self.assertEqual(run().returncode,1)
        self.manifest["version"]=0;self.assertEqual(run().returncode,2)

    def test_optional_missing(self):
        self.manifest["artifacts"][1]["required"]=False; self.b.unlink()
        r=self.result()
        self.assertTrue(r["passed"])
        self.assertEqual(r["optional_missing_count"],1)
        self.assertEqual([a for a in r["artifacts"] if a["name"]==self.b.name][0]["status"],"optional_missing")
    def test_optional_list(self):
        optional=self.manifest["artifacts"].pop()
        self.manifest["optional_artifacts"]=[optional]
        self.b.unlink()
        self.assertTrue(self.result()["passed"])
        self.assertEqual(self.result()["optional_missing_count"],1)
        optional["name"]=self.a.name
        with self.assertRaisesRegex(ValueError,"duplicate"): manifest_entries(self.manifest)
    def test_optional_invalid(self):
        self.manifest["artifacts"][1].update(required=False,format="zip")
        self.assertIn("format_fail",self.kinds())
    def test_auto_unknown_fails_closed(self):
        self.manifest["artifacts"][1]["format"]="auto"
        self.assertIn("format_fail",self.kinds())
        p=self.directory/"unknown.xyz"; p.write_bytes(b"x")
        self.assertEqual(check_format(p,"auto")[0],"unverified")
        self.assertEqual(check_format(p,"raw")[0],"not_requested")
    def test_format_schema(self):
        for key,value in [("format","unknown"),("required","no")]:
            m=copy.deepcopy(self.manifest);m["artifacts"][0][key]=value
            with self.assertRaises(ValueError): manifest_entries(m)
    def fixture_zip(self, name, contents):
        path=self.root/name
        with zipfile.ZipFile(path,"w") as z:
            for n,data in contents.items(): z.writestr(n,data)
        return path
    def test_zip_crc(self):
        p=self.fixture_zip("good.zip", {"a.txt":b"hello"})
        self.assertEqual(check_format(p,"auto")[0],"pass")
        p.write_bytes(p.read_bytes().replace(b"hello",b"jello",1))
        self.assertEqual(check_format(p,"zip")[0],"fail")
    def test_wheel(self):
        p=self.fixture_zip("demo.whl", {"a.dist-info/METADATA":"Name: a", "a.dist-info/WHEEL":"Wheel-Version: 1.0", "a.dist-info/RECORD":""})
        self.assertEqual(check_format(p,"auto")[0],"pass")
        p=self.fixture_zip("broken.whl", {"a.dist-info/METADATA":"Name: a"})
        self.assertEqual(check_format(p,"auto")[0],"fail")
    def test_android_apk(self):
        p=self.fixture_zip("demo.apk",{"AndroidManifest.xml":"synthetic"})
        self.assertEqual(check_format(p,"auto")[0],"pass")
        p=self.fixture_zip("bad.apk",{"hello.txt":"not a manifest"})
        self.assertEqual(check_format(p,"auto")[0],"fail")
    def test_appx(self):
        p=self.fixture_zip("demo.msix",{"AppxManifest.xml":"synthetic","[Content_Types].xml":"synthetic","AppxBlockMap.xml":"synthetic"})
        self.assertEqual(check_format(p,"auto")[0],"pass")
        p=self.fixture_zip("bad.msix",{"AppxManifest.xml":"synthetic"})
        self.assertEqual(check_format(p,"auto")[0],"fail")
    def test_tar(self):
        p=self.root/"demo.tar.gz"
        with tarfile.open(p,"w:gz") as t:
            data=b"hello"; info=tarfile.TarInfo("a.txt"); info.size=len(data); t.addfile(info,io.BytesIO(data))
        self.assertEqual(check_format(p,"auto")[0],"pass")
        p.write_bytes(b"not an archive")
        self.assertEqual(check_format(p,"auto")[0],"fail")
    def test_missing_native_validator(self):
        with patch("audit_release.shutil.which",return_value=None):
            for kind in ("deb","snap","rpm"):
                self.assertEqual(check_format(self.a,kind)[0],"unverified")
    def test_real_deb(self):
        if not shutil.which("dpkg-deb"): self.skipTest("dpkg-deb unavailable")
        tree=self.root/"deb-tree"; ctl=tree/"DEBIAN"; ctl.mkdir(parents=True)
        (ctl/"control").write_text("Package: release-audit-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: Synthetic release audit fixture\n")
        (tree/"usr/share/release-audit").mkdir(parents=True)
        (tree/"usr/share/release-audit/test").write_text("fixture")
        deb=self.root/"fixture.deb"
        subprocess.run(["dpkg-deb","--build",str(tree),str(deb)],check=True,capture_output=True)
        self.assertEqual(check_format(deb,"deb")[0],"pass")
        self.assertEqual(check_format(deb,"apt")[0],"pass")
        deb.write_bytes(b"not a deb")
        self.assertEqual(check_format(deb,"deb")[0],"fail")
    def test_real_snap(self):
        if not shutil.which("unsquashfs") or not shutil.which("mksquashfs"): self.skipTest("squashfs-tools unavailable")
        tree=self.root/"snap-tree"; meta=tree/"meta";meta.mkdir(parents=True)
        (meta/"snap.yaml").write_text("name: release-audit-fixture\nversion: '1.0'\nsummary: Fixture\ndescription: Synthetic fixture\nconfinement: strict\n")
        snap=self.root/"fixture.snap"
        subprocess.run(["mksquashfs",str(tree),str(snap),"-noappend","-processors","1","-quiet"],check=True,capture_output=True)
        self.assertEqual(check_format(snap,"snap")[0],"pass")
        snap.write_bytes(b"not a snap")
        self.assertEqual(check_format(snap,"snap")[0],"fail")
    def test_mock_rpm_result(self):
        # Verifies dispatch and error propagation only; not native rpm validation.
        with patch("audit_release.native",side_effect=[b"demo\n1.2\n3\nx86_64\n",b""]) as native:
            self.assertEqual(check_format(self.a,"rpm")[0],"pass")
            self.assertEqual([c.args[0] for c in native.call_args_list],["rpm","rpmkeys"])
        with patch("audit_release.native",side_effect=Unverified("missing")):
            self.assertEqual(check_format(self.a,"rpm")[0],"unverified")

if __name__=="__main__":unittest.main()
