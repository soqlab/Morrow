#!/usr/bin/env bash
# Tests the admission policies against a real API server: every pass-* example must be accepted
# without a warning, every fail-* example accepted with the warning named in its first line (the
# policies only warn). Nothing is stored. Needs kubectl, and a cluster with the Istio, Envoy Gateway
# and cert-manager CRDs; CI uses kind (.github/workflows/kubernetes.yml).
set -euo pipefail
cd "$(dirname "$0")"

kubectl apply -f policies/

# A CEL expression that does not fit the CRD's schema shows up here.
for policy in $(kubectl get validatingadmissionpolicies -o name | grep /morrow-pq-); do
  for _ in $(seq 30); do
    seen=$(kubectl get "$policy" -o jsonpath='{.status.observedGeneration}')
    [ -n "$seen" ] && break
    sleep 1
  done
  [ -n "$seen" ] || { echo "FAIL $policy was never checked by the API server"; exit 1; }
  problems=$(kubectl get "$policy" -o jsonpath='{.status.typeChecking.expressionWarnings}')
  [ -z "$problems" ] || { echo "FAIL $policy: $problems"; exit 1; }
done

# The API server picks new policies up after a moment; wait until one answers.
for _ in $(seq 60); do
  kubectl apply --dry-run=server -f examples/cert-manager/fail-p256-ca.yaml 2>&1 | grep -q morrow-pq && break
  sleep 1
done
sleep 5

failed=0
for file in examples/*/{pass,fail}-*.yaml; do
  case "$file" in examples/morrow-images/*) continue ;; esac   # kyverno test
  if ! out=$(kubectl apply --dry-run=server -f "$file" 2>&1); then
    echo "FAIL $file was refused: $out"; failed=1; continue
  fi
  warnings=$(grep -c "morrow-pq" <<<"$out" || true)
  case "$(basename "$file")" in
    pass-*) [ "$warnings" = 0 ] && echo "ok   $file" || { echo "FAIL $file: unexpected $out"; failed=1; } ;;
    fail-*)
      want=$(sed -n '1s/^# warning: //p' "$file")
      if [ -n "$want" ] && [ "$warnings" = 1 ] && grep -qF "$want" <<<"$out"; then echo "ok   $file"
      else echo "FAIL $file: wanted one warning with \"$want\", got: $out"; failed=1; fi ;;
  esac
done
exit $failed
