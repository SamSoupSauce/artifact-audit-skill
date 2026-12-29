---
name: release-artifact-audit
description: Audit required and optional release artifacts for missing or unexpected packages, checksums, structural validity, expected package metadata and declared payload files, with CI reports.
summary: Verify release artifacts and explicit metadata/payload contracts locally without installation or execution.
version: "1.2.0"
tags: [release, ci, build, packaging, checksums, devops]
---

# Release Artifact Audit

Use when developers need evidence that release files match the declared build matrix. Read README.md before choosing checks. This is read-only structural and contract validation, not a security, signature, installation or runtime guarantee.

1. Identify the authorized stable local release folder, intended version, mandatory/optional target files, trusted independent hashes, and any package identity or payload rules. Use example-manifest.json as a starting point; never invent required targets. For absent optional outputs report skipped, but validate them strictly when present.
2. Create a JSON manifest outside the release folder. Each entry accepts explicit format, min_bytes, sha256, expected_metadata (name/version/release/os/architecture where meaningful), required_files and forbidden_files (exact package-root-relative POSIX paths). See the supported per-format contract table; never claim an unsupported field is verified.
3. Keep audit_release.py, contract_checks.py and ci_reports.py together unchanged. Run `python3 audit_release.py manifest.json dist --json`; use `--markdown` or `--junit` for release gates. Never accept a checksum generated from the same unchecked artifact as independent evidence. Do not use raw to hide an invalid package.
4. Format, metadata, payload and hash findings are separate. Exit 0 means declared checks passed, 1 findings (including unverified requested checks), 2 input errors. Unknown format, absent native validator, unsupported requested field or unavailable inventory must remain unverified. Read exact details; an optional-but-present artifact that fails is a blocker.
5. Report a concise matrix and prioritized corrections. Repeat after the build is fixed. Keep signature/trust, install and runtime smoke tests separate. No automatic package execution, installation, extraction, mounts, network, credential use, deployment, or release-folder writes. Only explicit user authorization can publish.
6. Tests are local: `python3 -m unittest -v`. Availability of native validators controls which fixture tests run. Read the README test notes before claiming platform coverage.

Format coverage: ZIP/TAR/wheel/Android APK/JAR/MSIX, Debian/APT, Snap, RPM, Alpine APK v2, Windows MSI, Linux Type 2 AppImage, flat macOS PKG and DMG. See README for exact limitations, including Alpine v3 and PKG/DMG inventory limitations. No automatic validator installation.
