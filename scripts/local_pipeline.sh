#!/usr/bin/env bash
# End-to-end demonstration with real tools and a throwaway signing key.
# usage: scripts/local_pipeline.sh [insecure-service|hardened-service] [image.tar]
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 1
sample="${1:-insecure-service}"
case "$sample" in
  insecure-service | hardened-service) ;;
  *) echo "unknown sample: $sample" >&2; exit 64 ;;
esac
work="$(mktemp -d)" || exit 1
trap 'rm -rf "${work:?}"' EXIT
out="${root:?}/demo-output/${sample:?}"
mkdir -p "$out/reports" || exit 1
cp -R "$root/samples/$sample" "$work/src"

if [ "$sample" = "insecure-service" ]; then
  # A fake token, generated now so that no secret-like string is ever committed.
  token="$(head -c 400 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 36)"
  printf 'GITHUB_TOKEN = "ghp_%s"\n' "$token" >"$work/src/settings.py"
fi

bash "$root/ci/security-stages.sh" "$work/src" "$out/reports" "${2:-}"

tar -czf "$work/release.tar.gz" -C "$work/src" .
export COSIGN_PASSWORD=local-demo
(cd "$work" && cosign generate-key-pair >/dev/null 2>&1)
signature=missing provenance=missing
if cosign sign-blob --key "$work/cosign.key" --use-signing-config=false --tlog-upload=false \
     --bundle "$out/signature.json" --yes "$work/release.tar.gz" >/dev/null 2>&1; then
  signature=failed
  cosign verify-blob --key "$work/cosign.pub" --insecure-ignore-tlog=true \
    --bundle "$out/signature.json" "$work/release.tar.gz" && signature=verified
fi
echo '{"buildDefinition":{"buildType":"https://supplyguard.local/buildtypes/demo/v1"},"runDetails":{"builder":{"id":"https://supplyguard.local/builders/demo"}}}' >"$work/predicate.json"
if cosign attest-blob --key "$work/cosign.key" --use-signing-config=false --tlog-upload=false \
     --predicate "$work/predicate.json" --type slsaprovenance1 \
     --bundle "$out/provenance.json" --yes "$work/release.tar.gz" >/dev/null 2>&1; then
  provenance=failed
  cosign verify-blob-attestation --key "$work/cosign.pub" --insecure-ignore-tlog=true \
    --type slsaprovenance1 --bundle "$out/provenance.json" "$work/release.tar.gz" && provenance=verified
fi
echo "signature: $signature, provenance: $provenance (local demonstration key)"

image=()
if [ -n "${2:-}" ]; then image=(--image "$2"); fi
PYTHONPATH="$root/backend" python3 -m app.cli gate --reports "$out/reports" \
  --policy "$root/ci/policies/release.json" --signature "$signature" --provenance "$provenance" \
  --output "$out" "${image[@]}"
status=$?
echo "gate exit code: $status"
exit "$status"
