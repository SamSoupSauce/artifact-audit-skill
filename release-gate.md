# Release gate

- Confirm exact mandatory and optional filenames, release and target matrix.
- Compare independently trusted digests where available.
- Verify structural checks and explicit package metadata and payload contracts. Unsupported fields/formats or missing tools are unverified, not passes.
- Run local text, JSON, Markdown or JUnit audit. Preserve exit status; present optional packages must pass.
- Resolve failures, including unexpected paths, stale version or wrong architecture. Never rewrite expected digests to hide mismatches.
- Separately perform signature and provenance verification, installation/runtime smoke testing and target-specific tests. Never execute packages in the audit.
- Get release owner authorization before publication.
