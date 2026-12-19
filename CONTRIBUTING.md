# Pull requests and releases

Use a [Conventional Commit](https://www.conventionalcommits.org/) subject for the PR title.
Base the type, scope, and subject on the primary goal. Keep the title unchanged
for incidental edits. For example, adding IPv6 support and fixing a README typo
still warrants `feat: support IPv6`.

Follow the [PR template](.github/pull_request_template.md) when writing or updating
the description, including via CLI or API. The description becomes the squash commit body.
Squash and merge with the suggested title intact. Individual commits on the branch can be work in progress.

## Conventional Commits

- `fix: reject invalid hostnames` requests a patch release.
- `feat(dns): support IPv6` requests a minor release.
- `feat!: change the authentication format` signals a breaking change.

The title check accepts `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
`revert`, `style`, and `test`. A scope in parentheses and a breaking-change marker
(`!`) are optional. Follow the colon with a space and a description.

On each push to `master`, [semantic-release](https://semantic-release.gitbook.io/semantic-release/)
reads the commits since the last release. It automatically creates a version tag
and a GitHub release with generated notes when a release is due. There is no
release branch or release PR.

The first release is `v1.0.0`. After that, the highest applicable bump wins.
Performance improvements (`perf:`) get a patch release. Routine changes such as
`docs:`, `ci:`, and `chore:` alone skip a release unless marked as breaking.
