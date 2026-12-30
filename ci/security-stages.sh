#!/usr/bin/env bash
# Stages 1-5: run each scanner over a source directory and write its report.
# A stage that fails leaves NO report, so the gate treats it as not run.
set -uo pipefail
src="$(cd "${1:?usage: security-stages.sh <source-dir> <report-dir> [image.tar]}" && pwd)" || exit 1
mkdir -p "${2:?report directory required}" || exit 1
out="$(cd "$2" && pwd)" || exit 1
image="${3:-}"
# Remove only this script's own earlier reports.
for name in dependencies-trivy dependencies-grype secrets-gitleaks iac-checkov image-trivy image-grype; do
  rm -f "${out:?}/$name.json"
done
rm -f "${out:?}/sbom.cdx.json" "${out:?}/sbom.spdx.json" "${out:?}/sbom-image.cdx.json" "${out:?}/stages.txt"

# Scan a copy without the repository's own scanner settings: a .checkov.yaml can switch
# every check off or load code, and .gitleaks* files can hide secrets.
work="$(mktemp -d)" || exit 1
trap 'rm -rf "${work:?}"' EXIT
cp -R "$src" "$work/source" || exit 1
find "$work/source" \( -name .checkov.yaml -o -name .checkov.yml -o -name .gitleaks.toml \
  -o -name .gitleaksignore \) -delete || exit 1
src="$work/source"
if [ -n "$image" ]; then image="$(realpath "$image")" || exit 1; fi
cd "$work" || exit 1 # scanners also read configuration from the current directory

stage() { # name report command...
  local name=$1 report=$2
  shift 2
  if "$@" >"$out/$name.log" 2>&1 && [ -s "$out/$report" ]; then
    echo "$name: ran" | tee -a "$out/stages.txt"
  else
    rm -f "${out:?}/${report:?}"
    echo "$name: NOT RUN or failed (see $name.log)" | tee -a "$out/stages.txt"
  fi
}

stage dependencies-trivy dependencies-trivy.json \
  trivy fs --scanners vuln --format json --output "$out/dependencies-trivy.json" "$src"
stage dependencies-grype dependencies-grype.json \
  grype "dir:$src" -o json --file "$out/dependencies-grype.json"
# Run from inside the copy so reported paths are relative and stable between runs.
stage secrets secrets-gitleaks.json bash -c \
  'cd "$1" && gitleaks dir . --redact=100 --ignore-gitleaks-allow --no-banner --exit-code 0 \
    --report-format json --report-path "$2"' _ "$src" "$out/secrets-gitleaks.json"
# Exit code 1 only means checks failed; the gate decides what that means.
stage iac iac-checkov.json bash -c \
  'checkov -d "$1" -o json --quiet --skip-download >"$2"; [ $? -le 1 ]' _ "$src" "$out/iac-checkov.json"
stage sbom sbom.cdx.json \
  syft scan "dir:$src" -q -o "cyclonedx-json=$out/sbom.cdx.json" -o "spdx-json=$out/sbom.spdx.json"
if [ -n "$image" ]; then
  stage image-trivy image-trivy.json \
    trivy image --scanners vuln --format json --output "$out/image-trivy.json" --input "$image"
  stage image-grype image-grype.json \
    grype "docker-archive:$image" -o json --file "$out/image-grype.json"
  stage image-sbom sbom-image.cdx.json \
    syft scan "docker-archive:$image" -q -o "cyclonedx-json=$out/sbom-image.cdx.json"
fi
