#!/usr/bin/env bash
# Run from the repository root with a proposed tag. Print its release notes.
set -euo pipefail

tag=${1:?usage: bash .github/check-release.sh vX.Y.Z}
version=$(cargo metadata --locked --no-deps --format-version 1 |
    jq -er '.packages[] | select(.name == "async-snmp") | .version')
if [[ "$tag" != "v$version" ]]; then
    echo "Expected v$version from Cargo.toml, got $tag" >&2
    exit 1
fi

notes=$(awk -v heading="[$version]" '
    /^## / { capture = ($2 == heading); if (capture) count++; next }
    capture { print }
    END { if (count != 1) exit 1 }
' CHANGELOG.md) || {
    echo "Expected one CHANGELOG.md entry for $version" >&2
    exit 1
}
if [[ ! "$notes" =~ [^[:space:]] ]]; then
    echo "Empty CHANGELOG.md entry for $version" >&2
    exit 1
fi

sha=$(git rev-parse HEAD)
if ! git merge-base --is-ancestor "$sha" refs/remotes/origin/main; then
    echo "$sha must be on origin/main before release" >&2
    exit 1
fi

# A PR run or a green build for another commit cannot authorize this tag.
gh run list --workflow ci.yml --branch main --event push --commit "$sha" \
    --limit 1 --json headSha,status,conclusion |
    jq -e --arg sha "$sha" '.[0] | .headSha == $sha and .status == "completed" and .conclusion == "success"' >/dev/null || {
        echo "Expected successful main push CI for $sha" >&2
        exit 1
    }

printf '%s\n' "$notes"
