# Releasing

Pushing a `v*` tag runs `.github/workflows/release.yml`. The GitHub Action
(`trustabl/trustabl-probe-action`) defaults to `version: latest`, which resolves
through `github.com/trustabl/agent-network-access-probe/releases/latest`.
GitHub's "latest" skips pre-releases and drafts, so a release only reaches users
when it is promoted, and it is promoted only after it has been tested.

## Flow

1. **release** runs the Go tests, builds every archive with goreleaser and
   publishes the GitHub release as a **pre-release**. `/releases/latest` does not
   move. goreleaser writes the Homebrew cask and Scoop manifest but does not push
   them. The job then packs the MCP server, runs its smoke test (which installs
   this release's binary from the pre-release and scans the sample tool), and
   attaches the package, bundle and `server.json` to the release.
2. **gate-\*** jobs run in parallel against that exact tag, on the sample tool in
   `mcp/test/fixture`:
   - `gate-assets`: downloads all five archives from the public release URL,
     checks each against `checksums.txt`, runs the one for the runner (Linux
     amd64 and arm64, macOS, Windows) and checks the version, the findings and
     the allow list (`api.example.com:443`) it reports.
   - `gate-action`: `trustabl/trustabl-probe-action@main` with `version: <tag>`
     (the action verifies the sha256 itself and stops on a mismatch).
3. **promote** (needs every gate) marks the release as a full release and as
   latest. A pre-release tag (`vX.Y.Z-rc.N`) passes the gate and stays a
   pre-release.
4. After promote, and only then: **publish-taps** pushes the Homebrew cask and
   Scoop manifest (final tags only) and **publish-npm** publishes the packed MCP
   server to npm (when `NPM_TOKEN` is set), then re-attaches `server.json` with
   the npm package added.

If a gate fails, the workflow fails, nothing is promoted, and nothing in step 4
runs. The pre-release stays on GitHub and nobody on `latest` is affected.

## When the gate fails

Read the failing job. Either the release is broken or an integration is.

- **Release is broken**: fix it, delete the pre-release and the tag
  (`gh release delete vX.Y.Z --cleanup-tag`), and tag again with a new version.
- **Action is broken** (its `main` is at fault): fix it there, then re-run the
  failed jobs (Actions, "Re-run failed jobs"). The gate always tests the action
  at `main`, so no change here is needed. The jobs after the gate run once
  everything is green.
- **Fixture or gate script is wrong**: fix it on `main`, then tag again.
  Re-running uses the workflow and scripts of the tag commit.

## Promoting by hand

Only after the same checks have passed some other way. Both steps are safe to
repeat.

```sh
# 1. make it the latest release
id=$(gh api repos/trustabl/agent-network-access-probe/releases/tags/vX.Y.Z --jq .id)
gh api -X PATCH repos/trustabl/agent-network-access-probe/releases/$id -F prerelease=false -f make_latest=true
```

Then re-run the `publish-taps` and `publish-npm` jobs of the tag's run. The
cask and manifest are in the `tap-files` artifact of that run.

## Running the gate check locally

```sh
scripts/release-gate.sh vX.Y.Z-rc.N mcp/test/fixture
```

It needs `curl`, `jq` and `bash`.
