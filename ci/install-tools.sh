#!/usr/bin/env bash
# Installs pinned scanner releases for Linux x86_64 and checks each SHA-256 before use.
# Third-party scanner actions are avoided on purpose: in March 2026 trivy-action's tags
# were repointed at malware (GHSA-69fq-xp46-6x23).
set -euo pipefail
dest="${1:?usage: install-tools.sh <directory>}"
mkdir -p "$dest"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

fetch() { # url sha256 output
  curl -fsSL --retry 3 -o "$work/$3" "$1"
  echo "$2  $work/$3" | sha256sum -c --quiet -
}
fetch https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy.tgz
fetch https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe grype.tgz
fetch https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 syft.tgz
fetch https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks.tgz
fetch https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe cosign
fetch https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c opa

for tool in trivy grype syft gitleaks; do tar -xzf "$work/$tool.tgz" -C "$dest" "$tool"; done
install -m 0755 "$work/cosign" "$dest/cosign"
install -m 0755 "$work/opa" "$dest/opa"

# Checkov is a Python package; the version is pinned (its dependencies are not hash-locked).
python3 -m venv "$dest/checkov-venv"
"$dest/checkov-venv/bin/pip" install --quiet checkov==3.4.20
ln -sf "$(cd "$dest" && pwd)/checkov-venv/bin/checkov" "$dest/checkov"
