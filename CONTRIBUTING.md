# Pull requests and releases

Use a [Conventional Commit](https://www.conventionalcommits.org/) subject for the PR title.
Base the type, scope, and subject on the primary goal. Keep the title unchanged
for incidental edits. For example, adding IPv6 support and fixing a README typo
still warrants `feat: support IPv6`.

Follow the [PR template](.github/pull_request_template.md) when writing or updating
the description, including via CLI or API. The description becomes the squash commit body.
Squash and merge with the suggested title intact. Individual commits on the branch can be work in progress.

## Container builds

The [container workflow](.github/workflows/container.yml) uses one shared path
filter for PR builds and publishing on `master`. It covers Go files, `go.mod`,
`go.sum`, `Dockerfile`, `.dockerignore`, `Makefile`, and all files under
`.github/release/` and `.github/workflows/`.


## Conventional Commits

- `fix: reject invalid hostnames` requests a patch release.
- `feat(dns): support IPv6` requests a minor release.
- `feat!: change the authentication format` signals a breaking change.

The title check accepts `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
`revert`, `style`, and `test`. A scope in parentheses and a breaking-change marker
(`!`) are optional. Follow the colon with a space and a description.

On pushes to `master`, Release Please reads the merged commits and maintains a
release PR with the changelog. Merge that PR to create the Git tag and GitHub
release. The container workflow publishes on pushes to `master` independently.
