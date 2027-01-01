# Releasing

GitHub Actions run the checks and publish releases.

## What runs where

- **Every branch push and pull request**
  (`.github/workflows/ci.yml`): unit tests on x86_64 and aarch64, in
  strict mode, so a firewall test that would quietly skip fails instead;
  then `cargo clippy -D warnings`; and `cargo audit`, which fails on any
  advisory against `Cargo.lock` that `.cargo/audit.toml` does not list
  with its reason.
- **The Release workflow** (`.github/workflows/release.yml`):
  1. Builds the release binaries on Debian bookworm for both
     architectures.
  2. Runs every `deploy/e2e/run-*-test.sh` suite against exactly those
     binaries, on both architectures.
  3. Started with a version, it then tags and publishes; started without
     one, or by the nightly schedule, it stops here.

  The nightly run (03:17 UTC, on `main`) catches a broken suite the day
  it breaks instead of on release day. It skips itself when `main` has
  not moved since the last green nightly. GitHub emails a failed
  scheduled run to whoever last changed the `cron:` line.

  A release publishes:
  - `wireserve-<version>-<arch>-linux.tar.gz`: the agent, for bare metal.
  - `wireserve-coordinator-<version>-<arch>-linux.tar.gz`: the
    coordinator and `wireserve-admin`.
  - `wireserve-<version>-x86_64-windows.zip`: the Windows agent with the
    `wireguard.dll` it was tested against (the release's `build-windows`
    job builds it and runs the agent's tests, the real-driver ones
    included, on an elevated Windows runner).
  - `SHA256SUMS`.
  - `ghcr.io/<owner>/wireserve-coordinator:<version>` for amd64 and
    arm64, with `wireserve-admin` inside. A pre-release does not move
    `latest`.

## Cutting a release

On GitHub: Actions → Release → Run workflow, on `main`, with the version,
such as `1.0.0-rc.1` (without a `v`). The workflow then:

1. runs `deploy/release.sh`, which sets the version in `Cargo.toml`,
   `Cargo.lock` and the download commands of the README and docs, and
   commits "Release 1.0.0-rc.1", on a branch of its own,
   `release/v1.0.0-rc.1`;
2. builds that commit, and runs the CI checks and every e2e suite on it;
3. tags it `v1.0.0-rc.1` and publishes;
4. moves `main` to it, or merges it if `main` moved on meanwhile, and
   deletes the branch.

Without a version it is a dry run, on any branch: it builds, runs the e2e
suites and publishes nothing.

Versions are semver, as Cargo requires: `1.0.0-rc.1`, not `1.0-rc1`.
Anything with a hyphen becomes a GitHub pre-release.

**If a run fails before the tag**, nothing was published and `main` has not
changed. Fix the problem and start it again with the same version. **If it
fails after the tag**, use "Re-run failed jobs": the tag stands, and the
binaries it tested are still there.

## One-time setup

- **The workflow pushes to `main`.** If `main` is ever protected, GitHub
  Actions needs to be allowed past it.
- **ghcr package:** after the first release, open the
  `wireserve-coordinator` package on GitHub and check that it is
  public. If it isn't, change its visibility once in the package
  settings.
