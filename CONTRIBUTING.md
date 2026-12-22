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

## Publishing the container

Run `node --test .github/container/publish.test.mjs` (Node 22+) for the isolated
promotion checks. Container PRs also run `make build`. Keep
`DYNDNS_FOR_LINODE_API_TOKEN` unset when testing.

Matching master pushes serialize the build and GHCR publish. The publisher
checks or creates `sha-<full SHA>` first, then copies that exact manifest to
`latest` only for a descendant of the published revision. This existing
package requires readable `latest`. A missing tag stops promotion.

This assumes one writer, fresh registry reads and all earlier writes settled.
A second check (HEAD) guards against a single false missing SHA lookup.
If both reads falsely report absence, a push can replace an existing SHA.
A stale successful read or a late PUT can still roll back `latest`.

### Cutover and recovery

- Before merge, drain old Container pushes and check for additional runs.
  Old reruns bypass the lock for 30 days from each initial run. Verify all
  old publishers are retired or their rerun windows have expired before
  relying on serialization. Exclude other writers. Recheck that `latest`
  uniquely matches the successful master SHA and digest pinned in `legacy`
  in `.github/container/publish.mjs`. If it changed, stop and review the
  mapping before merging.
- On missing or conflicting tags, interruption or an uncertain PUT, pause
  publishing, including queued runs. Confirm outstanding writes have settled
  with the registry operator if necessary. A failed job or one read cannot
  establish this. Compare fresh SHA and latest digests with successful master
  runs and verify revision labels and ancestry. Keep a verified newer latest.
- Fix read access first. If latest is confirmed lost, have an authorized
  maintainer restore the exact last verified latest manifest by digest under
  exclusive access. Verify the digest on readback. If provenance or settlement
  is unclear, stay paused. Once reconciled, resume and rerun the affected
  new workflow if needed. It reuses the verified SHA image.

## Dependency coverage

GitHub’s dependency graph lists Go modules, GitHub Actions and the npm release
tooling, but not the Dockerfile base images. Check Renovate’s Dependency
Dashboard for both image lookups and review upstream security notices for
[Go](https://go.dev/security/) and [Distroless](https://github.com/GoogleContainerTools/distroless/security).
Do not rely on Dependabot alerts for these images.
