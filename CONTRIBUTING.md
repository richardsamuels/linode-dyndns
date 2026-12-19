# Pull requests and releases

Use a [Conventional Commit](https://www.conventionalcommits.org/) subject for the PR title.
Squash and merge with the suggested title intact. Individual commits on the branch can be work in progress.

- `fix: reject invalid hostnames` requests a patch release.
- `feat(dns): support IPv6` requests a minor release.
- `feat!: change the authentication format` signals a breaking change.

The title check accepts `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
`revert`, `style`, and `test`. A scope in parentheses and a breaking-change marker
(`!`) are optional. Follow the colon with a space and a description.

On pushes to `master`, Release Please reads the merged commits and maintains a
release PR with the changelog. Merge that PR to create the Git tag and GitHub
release. The container workflow publishes on pushes to `master` independently.
