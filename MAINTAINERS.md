# Maintainers

How maintainers are chosen is in [GOVERNANCE.md](GOVERNANCE.md).

| GitHub | Role | Areas |
| --- | --- | --- |
| `@Arsslensoft` | Lead maintainer | Everything |

To reach the maintainers, see [SUPPORT.md](SUPPORT.md). Vulnerabilities go through
[GitHub security advisories](https://github.com/Arsslensoft/Klavidor-Server/security/advisories/new)
only, as [SECURITY.md](SECURITY.md) says.

## Cutting a release

A release is a `chore: release X.Y.Z` pull request, then a hand-pushed `vX.Y.Z` tag on the merge
commit, which starts `release.yml`. The pull request moves every place that carries the version:

- `Cargo.toml` and `web/package.json`, with both lockfiles;
- `CHANGELOG.md`;
- the deploy files: `deploy/helm/kemlock-server/Chart.yaml` (`version` and `appVersion`), the Home
  Assistant add-on (`config.yaml` version and the image in its `Dockerfile`), and the floating image
  tag (the `MAJOR.MINOR` series before 1.0) in `compose.yaml` and the other files under `deploy/`.

Nothing else moves the deploy files. `tools/check-versions.sh` fails the `versions` CI job when one
has drifted from `Cargo.toml`, and says which; the add-on's image is pinned by digest and exists only
once the tag is pushed, so its Dockerfile may trail by a release, never lead.

A Proxmox container updates with the release verifier of the release it has installed (the tag,
from `deploy/proxmox/ct/kemlock-server.sh`, `kemlock_verifier_tag`). A change of the identity that
signs releases, or of the cosign version that verifier pins, leaves installed containers unable to
verify the next release until that script on `main` says where to take a newer verifier from. Make
that change with the release that needs it.

That verifier is also why a release carries the `x86_64`, `aarch64` and `armv7` Linux archives twice, as
`klavidor-server-<version>-…` and as `kemlock-<version>-…`: the one of 0.6.0 and before asks for the
second name. Dropping it leaves those containers unable to update.
