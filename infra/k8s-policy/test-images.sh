#!/usr/bin/env bash
# Tests the image signature policy with the Kyverno command line. Reads ghcr.io, so it needs a
# docker login that can read ghcr.io/soqlab/morrow while that package is private.
set -euo pipefail
cd "$(dirname "$0")"

# 1. The policy exactly as shipped accepts a release, and leaves other projects' images alone.
out=$(kyverno apply kyverno/morrow-images.yaml --registry \
  -r examples/morrow-images/pass-release.yaml -r examples/morrow-images/fail-other-signer.yaml 2>&1) || true
echo "$out"
grep -q "fail: 0, warn: 0, error: 0" <<<"$out"

# 2. Every image under ghcr.io/soqlab/morrow is signed, so the refusals need other images: widen
#    which images are checked. Who may sign stays as shipped.
widened=examples/morrow-images/policy-all-ghcr.yaml
trap 'rm -f "$widened"' EXIT
sed 's#glob: "ghcr.io/soqlab/morrow:\*"#glob: "ghcr.io/*"#' kyverno/morrow-images.yaml > "$widened"
grep -qF 'glob: "ghcr.io/*"' "$widened"
kyverno test examples/morrow-images --registry --detailed-results
