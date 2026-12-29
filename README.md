# Release Artifact Audit v1.2.0

Python 3.9+ · offline · read-only. Audit a declared release matrix with independent expected checksums, required/optional outputs, structural format validation, package identity contracts and payload inventory rules. All three Python source modules must remain together. No external Python dependencies.

## Quick start

```sh
python3 audit_release.py example-manifest.json ./dist
python3 audit_release.py example-manifest.json ./dist --json
python3 audit_release.py example-manifest.json ./dist --markdown
python3 audit_release.py example-manifest.json ./dist --junit
python3 -m unittest -v
```

Text, JSON, Markdown and JUnit reports go to stdout; output redirection is up to the caller. Do not place report files inside the audited folder. The report formats share identical audit logic and exit status: 0 all declared checks pass; 1 findings (including unverified requested checks); 2 invalid/inaccessible input. Strict extra-file checks by default; `--allow-extra` only for an agreed side-file policy. Case collisions always fail.

## Manifest schema (backward compatible)

```json
{
  "version": 1,
  "release": "Example 1.2.0",
  "artifacts": [
    {"name":"example-amd64.deb","format":"apt",
     "expected_metadata":{"name":"example","version":"1.2.0","architecture":"amd64","os":"linux"},
     "required_files":["usr/bin/example"],"forbidden_files":["usr/bin/example.debug"]}
  ],
  "optional_artifacts": [
    {"name":"example.snap","format":"snap"},
    {"name":"example-windows.zip","format":"zip","required_files":["example.exe"]}
  ]
}
```

| Field | Meaning |
| --- | --- |
| name | Exact flat filename, case-sensitive (ASCII letters/digits/dots/underscore/plus/dashes) |
| required | True by default in artifacts; false in optional_artifacts |
| min_bytes | Positive integer; default 1 |
| sha256 | Optional independently trusted expected digest (64 hex characters) |
| format | auto (default), explicit supported format, or raw |
| expected_metadata | Optional name, version, release (RPM), os, architecture strings; unsupported field is unverified |
| required_files | Optional list of exact regular-file paths inside the package/archive |
| forbidden_files | Optional list of exact paths that must not occur, including nonregular entries where inventory provides that |

Use literal root-relative POSIX paths, no globs, traversal, absolute/drive paths or repeated paths. Leading ./ is normalized. A symlink/directory does not satisfy a required regular-file contract. Unsupported inventories and ambiguous native listings are unverified, never silently skipped. MSI listing verifies file entries, not installation outcomes. Required and forbidden paths cannot overlap.

Exact package name/version/release matching; OS case insensitive; familiar architecture aliases (amd64/x86_64, x64, aarch64/arm64, common i386 variants) are normalized. For a multi-target metadata record, expected architecture/OS must occur in its declared targets. OS is a packaging-family or platform-tag claim, not proof that every binary targets that OS. Architecture comes from package metadata, AppImage ELF machine, or wheel tags, not the artifact name. Raw and generic archives expose no standard package identity. A file can be structurally valid and still fail its contract.

## Check matrix

| Format | Structural check | Metadata | Payload rules | Requirements |
| --- | --- | --- | --- | --- |
| apt / deb | Debian control metadata and file listing | Package, Version, Architecture, Linux | Yes | dpkg-deb |
| snap | SquashFS superblock and canonical snap.yaml | name/version, simple inline architecture list, Linux | Yes | unsquashfs |
| rpm | RPM metadata and digest check, not signer trust | name/version/release/architecture, Linux | Yes, native file listing | rpm + rpmkeys |
| zip | ZIP structure and CRC of readable members | none | Yes | Python |
| tar | TAR headers and regular member data | none | Yes | Python |
| wheel | ZIP CRC and expected dist-info entries | METADATA name/version, recognized WHEEL tags | Yes | Python |
| android-apk | ZIP CRC and AndroidManifest.xml entry | Android; package/versionName/native-code if aapt available | Yes | Python; aapt optional |
| jar | ZIP CRC and readable members | none | Yes | Python |
| appx | ZIP CRC, MSIX/Appx manifest/block-map entries | XML Identity Name/Version/ProcessorArchitecture, Windows | Yes | Python |
| alpine-apk | APK v2 gzip/TAR streams, .PKGINFO, payload; not signature or per-file digest validation | pkgname/pkgver/arch, Linux | Yes, excluding known package control entries | Python |
| msi | MSI database Property table | ProductName/ProductVersion; Template architecture when recognized, Windows | File list | msiinfo; msiextract -l for payload |
| appimage | Type 2 ELF marker and section boundary, SquashFS superblock/listing, AppRun entry | ELF machine, Linux | Yes | unsquashfs |
| pkg | Flat XAR container table and expected component or distribution entries | macOS | Unverified (nested payload not inspected) | xar |
| dmg | hdiutil imageinfo and verify (no mounting) | macOS | Unverified (filesystem not mounted) | hdiutil on macOS |
| raw | size/hash only, explicit opt-in | none | Unverified if requested | Python |

Auto detects suffixes, including APK gzip/ADB vs Android ZIP. Alpine APK v3 ADB and AppImage Type 1 are not supported and remain unverified. Unknown formats remain unverified; raw explicitly means no format validity check. PKG checks container table, not nested payload or installer scripts. DMG image checksum verification does not prove trust or inspect contents; an image without supported verification may fail the gate. MSI database and file list do not verify cabinet bytes or installation behavior. Wheels, APK, JAR and APPX carry structural checks rather than full format/schema validation. Debian/APT means a local .deb/.udeb package, not repository index/signature. Snap parsing recognizes simple top-level scalars and inline architecture lists; complex YAML needs an independent review. Native tools must already be available; no automatic downloads.

## Interpretation and limits

- format_status / metadata_status / payload_status: pass for the specific declared check; fail for mismatch or invalid format; unverified where meaningful inspection cannot complete; not_requested when omitted; not_checked when the file is absent or an earlier format check blocks the contract.
- Optional absent is informational and JUnit skipped. Any present invalid/unverified required or optional artifact fails. Unexpected entries and case collisions appear as separate JUnit failures.
- JSON includes per-artifact metadata checks, payload checks, format details, digest evidence and findings. Markdown gives a scan-friendly release matrix. JUnit emits testcases per declared file plus failures for inventory-level findings; it is not a substitute for runtime tests.
- Native metadata capture is bounded to 1 MiB and each invocation to 60 seconds. ZIP/TAR/APK reads are bounded to 100k members and 2 GiB member data/decompressed APK data. Unsupported compression, limit, parse ambiguity or missing tool blocks a requested check. Never execute, install, extract or mount candidates. Metadata and archive paths are untrusted data. Inspect authorized stable local folders; do not use this checker as a sandbox for hostile or concurrently modified files.
- A computed digest alone does not prove trust. Compare to an independent digest, and separately verify signatures/provenance, installation, and runtime on target platforms. No signature verification, full filesystem validation, malware analysis or publish action.

## Testing and implementation references

Run the bundled unit tests. All 46 regressions passed on Linux. Real Debian, SquashFS and wixl-generated MSI fixtures test structure and declared metadata/payload; the MSI was inspected with msitools 0.106, not installed. Type 2 AppImage tests use a synthetic ELF header with a real SquashFS filesystem (not an executable AppImage). Alpine v2 fixtures are synthetic multi-stream gzip/TAR packages; no package-manager installation or signature check. Wheel/MSIX/Android structure uses synthetic ZIP examples. RPM and macOS PKG/DMG native dispatch/error handling are mocked unless explicitly noted in the changelog. Native validator fixture tests skip when tools are not present. Windows and macOS execution not tested.

References for native inspection: [AppImage Type 2 runtime ELF boundary](https://github.com/AppImage/type2-runtime/blob/main/src/runtime/runtime.c), [msiinfo commands](https://manpages.debian.org/testing/msitools/msiinfo.1.en.html), [msiextract list-only](https://manpages.debian.org/trixie/msitools/msiextract.1.en.html), [Apple disk image verification](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), [XAR archive tool](https://github.com/mackyle/xar).

AI-assisted code distributed under the Mozilla Public License 2.0 (MPL-2.0); see LICENSE. No ongoing service included.

## License

This project is licensed under the Mozilla Public License 2.0 (MPL-2.0). See [LICENSE](LICENSE).
