# SPDX-License-Identifier: MPL-2.0
import gzip
import io
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch
from audit_release import audit,check_format,manifest_entries,Unverified
from ci_reports import markdown,junit

def tar_bytes(entries):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as t:
        for name,data in entries.items():
            member=tarfile.TarInfo(name); member.size=len(data); t.addfile(member,io.BytesIO(data))
    return buf.getvalue()

class Contracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name); self.dist=self.root/"dist"; self.dist.mkdir()
    def tearDown(self): self.temp.cleanup()
    def result(self,name,**kwargs):
        return audit({"version":1,"release":"Fixture","artifacts":[{"name":name,**kwargs}]},self.dist)
    def z(self,name,files):
        p=self.dist/name
        with zipfile.ZipFile(p,"w") as z:
            for k,v in files.items(): z.writestr(k,v)
        return p
    def test_zip_payload_pass(self):
        self.z("x.zip",{"bin/tool":b"binary","LICENSE":b"license"})
        r=self.result("x.zip",required_files=["bin/tool","LICENSE"],forbidden_files=["debug.txt"])
        self.assertTrue(r["passed"],r)
    def test_zip_payload_mismatch(self):
        self.z("x.zip",{"debug.txt":b"debug"})
        r=self.result("x.zip",required_files=["bin/tool"],forbidden_files=["debug.txt"])
        self.assertFalse(r["passed"])
        self.assertEqual(r["artifacts"][0]["payload_status"],"fail")
    def test_zip_directory_not_file(self):
        self.z("x.zip",{"empty/":b""})
        self.assertFalse(self.result("x.zip",required_files=["empty"])["passed"])
    def test_zip_ambiguous_path(self):
        self.z("x.zip",{"../unsafe":b"x"})
        self.assertFalse(self.result("x.zip",required_files=["unsafe"])["passed"])
    def test_missing_optional_contract(self):
        r=audit({"version":1,"release":"test","optional_artifacts":[{"name":"optional.deb","expected_metadata":{"name":"demo"}}]},self.dist)
        self.assertTrue(r["passed"]); self.assertEqual(r["artifacts"][0]["metadata_status"],"not_checked")
        self.assertEqual(ET.fromstring(junit(r)).get("skipped"),"1")
    def test_zip_metadata_unverified(self):
        self.z("x.zip",{"x":b"x"})
        r=self.result("x.zip",expected_metadata={"architecture":"amd64"})
        self.assertFalse(r["passed"])
        self.assertEqual(r["artifacts"][0]["metadata_status"],"unverified")
    def test_raw_payload_not_fake_pass(self):
        (self.dist/"x.raw").write_bytes(b"x")
        r=self.result("x.raw",format="raw",forbidden_files=["not-found"])
        self.assertFalse(r["passed"])
    def test_manifest_contract_validation(self):
        for d in ({"required_files":["../escape"]},{"required_files":["/absolute"]},{"required_files":["bin/x"],"forbidden_files":["./bin/x"]},{"expected_metadata":{"nonexistent":"x"}},{"expected_metadata":{"architecture":123}},{"required_files":"bad"}):
            with self.assertRaises(ValueError):
                manifest_entries({"version":1,"release":"x","artifacts":[{"name":"x.zip",**d}]})
    def test_tar_paths(self):
        p=self.dist/"x.tar.gz";p.write_bytes(gzip.compress(tar_bytes({"./bin/tool":b"tool"})))
        self.assertTrue(self.result(p.name,required_files=["bin/tool"],forbidden_files=["debug"])["passed"])
    def test_wheel_identity(self):
        self.z("test.whl",{"test.dist-info/METADATA":"Name: test\nVersion: 1.2\n","test.dist-info/WHEEL":"Wheel-Version: 1.0\nTag: cp39-cp39-manylinux_2_17_x86_64\n","test.dist-info/RECORD":"","test.py":"# demo"})
        r=self.result("test.whl",expected_metadata={"name":"test","version":"1.2","architecture":"amd64","os":"linux"},required_files=["test.py"])
        self.assertTrue(r["passed"],r)
        r=self.result("test.whl",expected_metadata={"version":"1.3"})
        self.assertEqual(r["artifacts"][0]["metadata_status"],"fail")
    def test_msix_identity(self):
        self.z("demo.msix",{"AppxManifest.xml":'<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Example.App" Version="1.2.3.0" ProcessorArchitecture="x64"/></Package>',"[Content_Types].xml":"placeholder","AppxBlockMap.xml":"placeholder"})
        self.assertTrue(self.result("demo.msix",expected_metadata={"name":"Example.App","version":"1.2.3.0","architecture":"amd64","os":"windows"})["passed"])
    def test_alpine_multistream(self):
        p=self.dist/"demo.apk"
        p.write_bytes(gzip.compress(tar_bytes({".SIGN.RSA.synthetic":b"test"}))+gzip.compress(tar_bytes({".PKGINFO":b"pkgname = demo\npkgver = 1.2-r0\narch = x86_64\n"}))+gzip.compress(tar_bytes({"usr/bin/demo":b"data",".env":b"synthetic"})))
        r=self.result(p.name,expected_metadata={"name":"demo","version":"1.2-r0","architecture":"amd64","os":"linux"},required_files=["usr/bin/demo"])
        self.assertTrue(r["passed"],r)
        self.assertEqual(r["artifacts"][0]["format_detected"],"alpine-apk")
        self.assertFalse(self.result(p.name,forbidden_files=[".env"])["passed"])
        p.write_bytes(p.read_bytes()[:-12])
        self.assertEqual(check_format(p,"alpine-apk")[0],"fail")
        p.write_bytes(gzip.compress(tar_bytes({".PKGINFO":b"pkgname = demo\npkgver = 1.0\narch = x86_64\n"})+b"x"*512+tar_bytes({"bin/demo":b"x"})))
        self.assertEqual(check_format(p,"alpine-apk")[0],"fail")
    def test_alpine_bad_and_v3(self):
        p=self.dist/"demo.apk"; p.write_bytes(gzip.compress(tar_bytes({"usr/bin/demo":b"x"})))
        self.assertEqual(check_format(p,"auto")[0],"fail")
        p.write_bytes(b"ADB.xxxxx")
        self.assertEqual(check_format(p,"auto")[0],"unverified")
    def test_msi_dispatch(self):
        p=self.dist/"demo.msi";p.write_bytes(b"mock")
        responses=[b"Property\nFile\n",b"Property\tValue\ns72\tl0\nProperty\tProperty\nProductName\tDemo\nProductVersion\t1.0\n",b"Template: x64;1033\n"]
        with patch("audit_release.native",side_effect=responses+responses+[b"Program Files/Demo/demo.exe\n"]):
            r=self.result(p.name,expected_metadata={"name":"Demo","architecture":"amd64","version":"1.0"},required_files=["Program Files/Demo/demo.exe"])
            self.assertTrue(r["passed"],r)
        with patch("audit_release.native",side_effect=Unverified("missing")):
            self.assertEqual(check_format(p,"msi")[0],"unverified")
    @unittest.skipUnless(all(shutil.which(t) for t in ("wixl","msiinfo","msiextract")),"msitools/wixl unavailable")
    def test_real_msi_contract(self):
        (self.root/"demo.txt").write_text("synthetic fixture")
        (self.root/"demo.wxs").write_text("""<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
          <Product Id="*" Name="Audit Fixture" Language="1033" Version="1.2.0" Manufacturer="Synthetic" UpgradeCode="11111111-1111-4111-8111-111111111111">
            <Package InstallerVersion="200" Compressed="yes" InstallScope="perMachine"/>
            <Media Id="1" Cabinet="product.cab" EmbedCab="yes"/>
            <Directory Id="TARGETDIR" Name="SourceDir">
              <Directory Id="ProgramFilesFolder"><Directory Id="INSTALLDIR" Name="AuditFixture">
                <Component Id="Main" Guid="22222222-2222-4222-8222-222222222222"><File Id="Demo" Source="demo.txt" KeyPath="yes"/></Component>
              </Directory></Directory>
            </Directory>
            <Feature Id="Feature" Title="Fixture" Level="1"><ComponentRef Id="Main"/></Feature>
          </Product>
        </Wix>""")
        p=self.dist/"fixture.msi"
        subprocess.run(["wixl","-a","x64","-o",str(p),"demo.wxs"],cwd=self.root,check=True,capture_output=True)
        r=self.result(p.name,expected_metadata={"name":"Audit Fixture","version":"1.2.0","architecture":"amd64","os":"windows"},required_files=["Program Files/AuditFixture/demo.txt"])
        self.assertTrue(r["passed"],r)
        self.assertFalse(self.result(p.name,expected_metadata={"version":"1.2.1"})["passed"])
        self.assertFalse(self.result(p.name,forbidden_files=["Program Files/AuditFixture/demo.txt"])["passed"])
        p.write_bytes(b"not an MSI")
        self.assertEqual(check_format(p,"msi")[0],"fail")
    def test_pkg_and_dmg_dispatch(self):
        p=self.dist/"demo.pkg";p.write_bytes(b"mock")
        with patch("audit_release.native",return_value=b"PackageInfo\nPayload\n"):
            self.assertEqual(check_format(p,"pkg")[0],"pass")
            r=self.result(p.name,required_files=["usr/bin/demo"])
            self.assertEqual(r["artifacts"][0]["payload_status"],"unverified")
        with patch("audit_release.native",return_value=b"unrelated\n"):
            self.assertEqual(check_format(p,"pkg")[0],"fail")
        p=self.root/"demo.dmg";p.write_bytes(b"mock")
        with patch("audit_release.native",return_value=b"") as native:
            self.assertEqual(check_format(p,"dmg")[0],"pass")
            self.assertEqual([c.args[1][0] for c in native.call_args_list],["imageinfo","verify"])
        with patch("audit_release.native",side_effect=Unverified("missing")):
            self.assertEqual(check_format(p,"dmg")[0],"unverified")
    @unittest.skipUnless(shutil.which("dpkg-deb"),"dpkg-deb unavailable")
    def test_real_deb_metadata_payload(self):
        tree=self.root/"tree"; (tree/"DEBIAN").mkdir(parents=True)
        (tree/"DEBIAN/control").write_text("Package: demo-fixture\nVersion: 1.2\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: Fixture\n")
        (tree/"usr/bin").mkdir(parents=True); (tree/"usr/bin/demo").write_text("fixture")
        p=self.dist/"test.deb"
        subprocess.run(["dpkg-deb","--build",str(tree),str(p)],check=True,capture_output=True)
        r=self.result(p.name,expected_metadata={"name":"demo-fixture","version":"1.2","architecture":"x86_64","os":"linux"},required_files=["usr/bin/demo"],forbidden_files=["debug"])
        self.assertTrue(r["passed"],r)
        r=self.result(p.name,expected_metadata={"architecture":"arm64"})
        self.assertEqual(r["artifacts"][0]["metadata_status"],"fail")
    @unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"),"squashfs tools unavailable")
    def test_real_snap_contract_and_appimage(self):
        tree=self.root/"snap-tree";(tree/"meta").mkdir(parents=True)
        (tree/"meta/snap.yaml").write_text("name: demo\nversion: '1.2'\narchitectures: [amd64]\n")
        (tree/"AppRun").write_text("fixture")
        p=self.dist/"test.snap"
        subprocess.run(["mksquashfs",str(tree),str(p),"-noappend","-processors","1","-quiet"],check=True,capture_output=True)
        r=self.result(p.name,expected_metadata={"name":"demo","version":"1.2","architecture":"x86_64"},required_files=["AppRun"])
        self.assertTrue(r["passed"],r)
        # Synthetic non-executable ELF header + actual SquashFS; verifies structural check only.
        payload=p.read_bytes();p.unlink()
        p=self.dist/"test.AppImage"
        ident=b"\x7fELF\x02\x01\x01\x00AI\x02"+b"\0"*5
        header=struct.pack("<16sHHIQQQIHHHHHH",ident,2,62,1,0,0,64,0,64,0,0,64,1,0)
        p.write_bytes(header+b"\0"*64+payload)
        r=self.result(p.name,expected_metadata={"architecture":"amd64","os":"linux"},required_files=["AppRun"])
        self.assertTrue(r["passed"],r)
        p.write_bytes(b"not an AppImage")
        self.assertEqual(check_format(p,"appimage")[0],"fail")
    def test_junit_and_markdown(self):
        (self.dist/"other").write_text("extra")
        r=audit({"version":1,"release":"<fixture>|","artifacts":[{"name":"missing.zip"}],"optional_artifacts":[{"name":"optional.zip"}]},self.dist)
        x=ET.fromstring(junit(r));self.assertEqual(x.get("tests"),"3");self.assertEqual(x.get("failures"),"2");self.assertEqual(x.get("skipped"),"1")
        self.assertIn("&lt;fixture&gt;&#124;",markdown(r))
        self.assertIn("optional_missing",markdown(r))
    def test_cli_reports_exit(self):
        p=self.root/"manifest.json";p.write_text(json.dumps({"version":1,"release":"x","artifacts":[{"name":"missing.zip"}]}))
        script=Path(__file__).with_name("audit_release.py")
        for flag in ("--markdown","--junit"):
            r=subprocess.run([sys.executable,str(script),str(p),str(self.dist),flag],capture_output=True,text=True)
            self.assertEqual(r.returncode,1)
            if flag=="--junit": self.assertEqual(ET.fromstring(r.stdout).get("failures"),"1")
            else: self.assertIn("FAIL",r.stdout)

if __name__=="__main__": unittest.main()
