# Pull requests and releases

Use a [Conventional Commit](https://www.conventionalcommits.org/) subject for the PR title.
Base the type, scope, and subject on the primary goal. Keep the title unchanged
for incidental edits. For example, adding IPv6 support and fixing a README typo
still warrants `feat: support IPv6`.

Follow the [PR template](.github/pull_request_template.md) when writing or updating
the description, including via CLI or API. The description becomes the squash commit body.
Squash and merge with the suggested title intact. Individual commits on the branch can be work in progress.

Container builds depend on changed files. Changes to Go files, `go.mod`, `go.sum`,
`Dockerfile`, `.dockerignore`, `Makefile`, or any file under `.github/release/` or
`.github/workflows/` trigger a PR build and publish an image when merged into
`master`. Keep both path lists in
[the container workflow](.github/workflows/container.yml) in sync with build inputs.

- `fix: reject invalid hostnames` requests a patch release.
- `feat(dns): support IPv6` requests a minor release.
- `feat!: change the authentication format` signals a breaking change.

The title check accepts `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
`revert`, `style`, and `test`. A scope in parentheses and a breaking-change marker
(`!`) are optional. Follow the colon with a space and a description.

On pushes to `master`, Release Please reads the merged commits and maintains a
release PR with the changelog. Merge that PR to create the Git tag and GitHub
release. The container workflow publishes on pushes to `master` independently.
