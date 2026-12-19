# Kubernetes policy pack: keep TLS post-quantum-ready

A handful of admission policies that notice when someone applies a configuration that would take
TLS below post-quantum-ready: TLS 1.3 available, nothing older than TLS 1.2, and the hybrid key
exchange X25519MLKEM768 on offer.

They only **warn and audit**. Nothing is refused until you decide so.

The checks use Kubernetes' built-in `ValidatingAdmissionPolicy`, because everything here can be
read from the object being applied and that needs no extra controller. The one exception is the
image signature: checking it means asking a registry, which the built-in policies cannot do, so
that policy is for [Kyverno](https://kyverno.io).

| File | Looks at | Warns when |
|---|---|---|
| `policies/ingress-nginx.yaml` | The ingress-nginx controller's ConfigMap | `ssl-protocols` leaves out TLS 1.3 or allows TLS 1.1 and older; `ssl-ecdh-curve` is a list without X25519MLKEM768 |
| `policies/istio-gateway.yaml` | Istio `Gateway` servers that terminate TLS | `maxProtocolVersion` turns TLS 1.3 off; `minProtocolVersion` is below TLS 1.2; `ecdhCurves` does not name X25519MLKEM768 |
| `policies/envoy-gateway.yaml` | Envoy Gateway `ClientTrafficPolicy` with a `tls` section | The same three, in `maxVersion`, `minVersion` and `ecdhCurves` |
| `policies/cert-manager.yaml` | cert-manager `Certificate` with `isCA: true` | The CA key is ECDSA P-256, or ECDSA with no size (P-256 up to cert-manager 1.21) |
| `kyverno/morrow-images.yaml` | Pods that run `ghcr.io/soqlab/morrow` | Nothing signed by Morrow's release workflow vouches for the image |

## Use it

Needs Kubernetes 1.30 or later. A policy for something you do not run does nothing.

```sh
kubectl apply -f infra/k8s-policy/policies/
kubectl apply -f infra/k8s-policy/kyverno/      # only with Kyverno 1.20 or later
```

Try it: this prints a warning and stores nothing.

```sh
kubectl apply --dry-run=server -f infra/k8s-policy/examples/ingress-nginx/fail-old-tls.yaml
```

When the warnings have stopped, refuse instead: change `validationActions: [Warn, Audit]` to
`[Deny, Audit]` in the binding at the end of a file, or at the top of the Kyverno policy.

Warnings go to whoever runs `kubectl apply`. If a pipeline or GitOps tool applies your changes, read
the audit log: with API server auditing on, violations are in the
`validation.policy.admission.k8s.io/validation_failure` annotation.

## What it cannot see

- **It reads configuration, not handshakes.** Whether a connection really uses X25519MLKEM768 also
  depends on the proxy's version, its TLS library, what stands in front of it and the visitor's
  browser. Morrow's check from outside (`https://morrow.soqlab.com`, or your own installation) does
  the handshake and shows what was chosen.
- **Only what is created or changed.** Objects already in the cluster are not checked until
  somebody applies them again.
- **Settings left out.** Defaults belong to the software. An empty `ssl-ecdh-curve` passes: it
  means OpenSSL's own list, which has X25519MLKEM768 from OpenSSL 3.5. ingress-nginx 1.12.8,
  1.13.9, 1.14.5 and 1.15.1 are built on an Alpine release that ships 3.5; older controllers may
  not be. Envoy's default list has it from Envoy 1.40, so the Istio and Envoy Gateway policies ask
  you to name it. An Envoy Gateway without any `ClientTrafficPolicy` is never looked at.
- **Plain Gateway API.** The standard `Gateway` has no field for TLS versions or key exchange
  groups, only free-form `tls.options` that each implementation defines. There is nothing portable
  to check, so this pack covers implementations.
- **Istio before 1.32**, where `ecdhCurves` is not a field of `Gateway`, and Istio's mesh settings
  (`meshConfig.tlsDefaults`), which are text inside a ConfigMap. On those versions remove the third
  check from `istio-gateway.yaml`, or it warns every time.
- **TLS inside your applications**, at a cloud load balancer, or between pods.
- **Where a certificate comes from.** The cert-manager policy sees the CAs you create, not the ones
  an outside issuer uses. P-256 matters here only for CAs: from 15 March 2027 Chrome, Edge and Apple
  stop trusting public chains that contain a P-256 CA. A site's own P-256 certificate is not
  affected, and Chrome does not block private CAs you install yourself.

TLS 1.2 is allowed next to TLS 1.3 so that old clients keep working. Those clients get classical
key exchange, as post-quantum groups exist only in TLS 1.3.

ingress-nginx has had no releases or security fixes since March 2026. The policy helps while you
move off it.

## The image signature policy

It accepts images signed without a long-lived key by `.github/workflows/release.yml` in this
repository, running for a version tag: the identity in [SECURITY.md](../../SECURITY.md). Any signature
by that identity on the image counts, the plain cosign one (from release 1.0.0) or a signed build
attestation (release 0.7.0 has only those, and passes). While the package on ghcr.io is private, Kyverno needs a pull secret in its
own namespace, named under `credentials` in the file. If the registry cannot be reached, pods still
start.

## Tests

`examples/` has files that must pass and files that must draw a warning, for every check. CI runs all
of them (`.github/workflows/kubernetes.yml`): the admission policies with `test.sh` against real API
servers of Kubernetes 1.34 and 1.37 and the real CRDs of Istio 1.32.2, Envoy Gateway 1.10.1 and
cert-manager 1.22.0; the image policy with `test-images.sh` and the Kyverno 1.20.0 command line. Every
image under `ghcr.io/soqlab/morrow` is signed, so the two images that must fail are public ones from
other projects, and that test widens which images the policy looks at, never who may sign. The examples check the policies, not the proxies: no ingress controller runs in CI.
