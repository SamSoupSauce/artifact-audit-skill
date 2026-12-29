# Changelog

## 1.2.0
- Add explicit package metadata contracts (including known CPU architecture aliases) and required/forbidden literal payload file paths.
- Extend format coverage with Alpine APK v2, MSI, Type 2 AppImage, flat XAR PKG and DMG. Missing validators or unsupported versions remain unverified.
- Add Markdown and JUnit XML CI reporting; preserve original JSON, text output and exit statuses.
- Maintain v1 manifests and required/optional semantics. No archive extraction, package execution, mounting or installation.
- Verification: 46 Linux regressions, including real Debian/Snap/SquashFS fixtures and a wixl-generated MSI checked with msitools 0.106. Alpine v2 and application archive fixtures are synthetic; RPM and macOS native command dispatch mocked, not platform-tested.
