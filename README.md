<div align="center">

<img src="https://raw.githubusercontent.com/vhco-pro/.github/main/profile/assets/stackweaver.png" alt="Stackweaver" width="150" />

# Stackweaver Orchestrator

[![Release](https://github.com/vhco-pro/stackweaver-orchestrator/actions/workflows/release.yml/badge.svg)](https://github.com/vhco-pro/stackweaver-orchestrator/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/vhco-pro/stackweaver-orchestrator?sort=semver)](https://github.com/vhco-pro/stackweaver-orchestrator/releases/latest)
[![CodeQL](https://github.com/vhco-pro/stackweaver-orchestrator/actions/workflows/codeql.yml/badge.svg)](https://github.com/vhco-pro/stackweaver-orchestrator/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vhco-pro/stackweaver-orchestrator/badge)](https://scorecard.dev/viewer/?uri=github.com/vhco-pro/stackweaver-orchestrator)
[![Docs](https://img.shields.io/badge/docs-stackweaver.sh-0ea5e9)](https://stackweaver.sh/docs)

Coordinates OpenTofu runs, Ansible jobs, and sync work across [Stackweaver](https://stackweaver.sh) execution pools.

</div>

## Usage

```bash
docker pull ghcr.io/vhco-pro/stackweaver-orchestrator:latest
```

See the [Stackweaver documentation](https://stackweaver.sh/docs) for deployment instructions.


## Verifying this Distribution

Every image published by this satellite is Sigstore-signed (keyless, via Fulcio + Rekor) and ships with build-provenance and SBOM attestations. To verify a specific tag:

```bash
cosign verify \
  --certificate-identity-regexp "^https://github\.com/vhco-pro/stackweaver-orchestrator/\.github/workflows/release\.yml@refs/tags/.+$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/vhco-pro/stackweaver-orchestrator:<tag>
```

The full verification guide including SBOM extraction, SLSA provenance (live after the Wave-6 visibility flip), and `gitsign verify` for sync commits lives at <https://stackweaver.sh/docs/security/verifying-releases>.

## Trademark

Stackweaver™ is a trademark of VH & Co. The Stackweaver name and word mark identify the official Stackweaver project; the source-code licence does not grant a right to use the mark in product names, hosted services, or company names. See the [Trademark Policy](https://github.com/vhco-pro/.github/blob/main/TRADEMARK.md) for the full terms.

## License

See [LICENSE](LICENSE) for the applicable terms.
