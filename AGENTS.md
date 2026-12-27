# Working on async-snmp

Read the [design principles](ARCHITECTURE.md) and [decision register](DECISIONS.md)
before reviewing code, reporting findings, changing behavior or designing APIs.
Reopen a recorded decision only for new evidence, a changed assumption or
implementation drift. Cite the decision ID and explain what changed. Report
cases outside its scope separately. Update the register when a decision changes.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing guidance.

## Releases

Follow [the release procedure](CONTRIBUTING.md#publish-a-release) when asked
to publish. Run the release check against the exact commit on `origin/main`
before creating a tag. Pushing a version tag starts publication. Never move,
delete or reuse a version tag. Verify both crates.io and the GitHub release.
