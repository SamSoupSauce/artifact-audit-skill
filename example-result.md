# Release audit: Example app v1.2.0

**FAIL** · 2/17 files · 14 optional missing

| Artifact | Required | Status | Format | Metadata | Payload | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| app-1.2.0-py3-none-any.whl | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-1.2.0.jar | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-alpine-x64.apk | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-android-arm64.apk | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-arm64.deb | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-arm64.tar.gz | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-x64.AppImage | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-x64.deb | yes | missing | not_checked | not_checked | not_checked | — |
| app-linux-x64.rpm | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-x64.snap | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-linux-x64.tar.gz | yes | ok | pass | not_requested | not_requested | fe90563ef54a0020efb7a1865ed7b90b6fe97381b563de86d14817c446b3b496 |
| app-macos-arm64.dmg | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-macos-arm64.pkg | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-macos-arm64.zip | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-windows-arm64.msix | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-windows-x64.msi | optional | optional_missing | not_checked | not_checked | not_checked | — |
| app-windows-x64.zip | yes | invalid | pass | not_requested | fail | 5a64d4514c3531f6bf9c1fa4dc0788bac29274258c0d4e2e0491c571a60abb3e |

## Findings
- {&quot;kind&quot;: &quot;missing&quot;, &quot;name&quot;: &quot;app-linux-x64.deb&quot;}
- {&quot;checks&quot;: [{&quot;path&quot;: &quot;app.exe&quot;, &quot;rule&quot;: &quot;required_files&quot;, &quot;status&quot;: &quot;pass&quot;}, {&quot;path&quot;: &quot;LICENSE&quot;, &quot;rule&quot;: &quot;required_files&quot;, &quot;status&quot;: &quot;fail&quot;}, {&quot;path&quot;: &quot;debug.pdb&quot;, &quot;rule&quot;: &quot;forbidden_files&quot;, &quot;status&quot;: &quot;fail&quot;}], &quot;detail&quot;: null, &quot;kind&quot;: &quot;payload_fail&quot;, &quot;name&quot;: &quot;app-windows-x64.zip&quot;}

Structural and declared contract checks only; not installation, signature trust, or runtime verification.

Example is generated from synthetic fixtures; no real release is represented.
