# bg-open-wallet Helm chart

Deploys the BGOW backend services onto the Terraform-provisioned EKS cluster
(`infra/deploy/terraform`). Images are digest-pinned (`linux/amd64`), and every pod runs
under PodSecurity Admission `restricted`. Each pod has a SPIFFE workload identity, a
default-deny NetworkPolicy. Signer workloads with HSM access use hardware PKCS#11.

```sh
helm upgrade --install bgow infra/deploy/helm/bg-open-wallet -n bg-open-wallet \
  -f infra/deploy/helm/bg-open-wallet/values-production.yaml \
  -f release-image-digests.yaml -f terraform-outputs.yaml
```

Rendering **fails closed** in each of these cases:

- A digest is missing, or a placeholder digest is used in production.
- A Terraform-derived value is empty (`values-production.yaml` header).
- A not-production-ready service is enabled in production.
- A StatefulSet has more than one replica, or has an HPA.
- An HSM or PostgreSQL egress allowlist is empty.
- The PodSecurity labels are not `restricted` in production.

## Namespace and PodSecurity Admission

`templates/namespace.yaml` renders the release Namespace. It carries
`pod-security.kubernetes.io/{enforce,audit,warn}` labels from `global.podSecurity`, plus
their `-version` labels (`v1.33` in production). Production requires
`global.namespace.create: true` and `restricted` for all three modes.

Helm stores its release record in the namespace before it creates resources, and
`--create-namespace` creates a namespace this chart cannot adopt. On the **first** install,
therefore, pre-create the namespace and mark it for adoption:

```sh
kubectl create namespace bg-open-wallet
kubectl label namespace bg-open-wallet app.kubernetes.io/managed-by=Helm
kubectl annotate namespace bg-open-wallet meta.helm.sh/release-name=bgow meta.helm.sh/release-namespace=bg-open-wallet
```

After that, Helm owns the PSA labels. The Namespace and the StorageClass are annotated
`helm.sh/resource-policy: keep`, so an uninstall never deletes workload state.

## Ingress and workload identity

Public ingress listeners enforce **TLS 1.3** restricted strictly to the two AES-GCM cipher suites
(`TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256`; ChaCha20-Poly1305 is prohibited) and disable
nginx's default self-signed fallback certificate (`ssl-reject-handshake: "true"`). In production,
`global.ingress.edgeTlsCustody: hsm-edge` enforces the non-exportable HSM-backed edge termination
contract (`docs/architecture/implementation-technology-stack.md`) with explicit OpenSSL 3
`pkcs11-provider` key URI binding (`global.ingress.hsmEdge`, requiring NGINX `>= 1.29.0` such as
`infra/key-management/Dockerfile.edge` — NOT stock `ingress-nginx` v1.15.1 / NGINX 1.27.1, which
rejects `store:pkcs11:`) and forbids plain exportable Kubernetes `tls.secretName` private keys on
public listeners.

For every exposed HTTPS backend, provision the Secret shown in its
`proxy-ssl-secret` annotation. Its `ca.crt` pins the backend issuing CA and its
`tls.crt` and `tls.key` are the ingress controller's scoped backend client
identity. Issue the workload server certificate with the Service DNS SAN
shown in `proxy-ssl-name`. The client Secret is separate from the public
listener and workload server Secrets. Use a controller whose annotation
risk policy admits `proxy-ssl-name` and whose configuration uses the chart's
privacy-minimised access log format.

The public `rp-registry` Ingress exposes ONLY signed projection read routes (`/rp-registry/`) and
user-authorized contact lookups (`/v1/lookups/contact`), excluding `/v1/admin/*` registrar mutations
and `/v1/admission`. Similarly, the public `wallet-provider` Ingress exposes ONLY explicit public
client endpoints (`/v1/bootstrap`, `/v1/unit/`, `/v1/device-evidence/`, `/v1/w2w/verifier-provisioning`,
`/proof-of-age/v1/`, `/v1/lifecycle/`), excluding `/` and all `/internal/*` nonce and lifecycle routes.

For the operator portal, `APP-OPERATOR` is `SYNTHETIC_FULL_V1`-only and disabled in
`values-production.yaml` (`enabled: false`). In synthetic/staging profiles it renders 5 isolated
per-module Deployments, Services, ServiceAccounts, NetworkPolicies, and Ingress/HTTPRoute objects
— one for each canonical `.test` authority from `baseline/test-profiles/synthetic-full-v1.yaml`
(`approval.operator.bg-open-wallet.test`, `audit.operator.bg-open-wallet.test`,
`incident-review.operator.bg-open-wallet.test`, `provider-registrar.operator.bg-open-wallet.test`,
`rp-registrar.operator.bg-open-wallet.test`), each pinned to its own `OPERATOR_MODULE`,
`OPERATOR_ORIGIN`, `OPERATOR_BACKEND_WRITES`, and backend connector. Each module passes
`--serve-static=true` and `--tls=true` container args with explicit PEM server cert/key and client
CA mTLS authentication (`OPERATOR_TLS_CERT_FILE`, `OPERATOR_TLS_KEY_FILE`,
`OPERATOR_TLS_CLIENT_CA_FILE`, `OPERATOR_TLS_CLIENT_AUTH=require`), uses `tcpSocket` probes
compatible with `needClientAuth=true`, enforces `backendProtocol: HTTPS` (never plaintext HTTP),
and enables module-scoped cookie sticky session affinity (`affinity: cookie` on Ingress and
`sessionPersistence` Cookie on Gateway API `HTTPRoute`) for multi-replica OIDC login continuity. Deploy the Keycloak HTTPS
pods in `bgow-iam` with `app.kubernetes.io/name: keycloak` and a listener on TCP 8443. Allow the
portal as a caller in the Keycloak ingress policy before strict mode. Resolve the
`OPERATOR_ISSUER` HTTPS authority to that service from the portal, with issuer identity and
certificate validation intact. Each of the 5 module workloads also carries an explicit TCP `8444`
egress rule (`modules.<module>.extraEgress`, matching `app.kubernetes.io/name: operator-backend`
and `bgow.eudi.bg/operator-module: <module>` by default) for its configured
`OPERATOR_BACKEND_ORIGIN` synthetic backend.

## Runtime environment contract

The chart uses the following sources for runtime configuration.

| Source | Rendered as |
| --- | --- |
| `services.<svc>.env` (map) | literal `env` entries; values pass through `tpl` (e.g. `{{ include "bg-open-wallet.fullname" . }}`) |
| `services.<svc>.database` | the service's own JDBC/R2DBC URL variable names (`verify-full`, CA at `/etc/bgow/postgres-ca/ca.crt`); user and password come via `secretKeyRef` from `<fullname>-<svc>-pg-cred` (`username`, `password`) |
| `services.<svc>.requiredEnv` (list) | `envFrom` the pre-provisioned Secret `<fullname>-<svc>-env`. It must contain every listed key, and is created by the release/secret pipeline, never in values. The list is also published as the pod annotation `bgow.eudi.bg/required-env` |
| `services.<svc>.extraEnv` / `envFrom` | appended verbatim (`EnvVar` / `EnvFromSource` lists) |
| `services.<svc>.tls.enabled` | Secret `<fullname>-<svc>-tls` (`tls.crt`, `tls.key`, `ca.crt`) mounted at `/etc/bgow/tls` |
| `services.<svc>.secretMounts` | additional read-only Secret mounts (e.g. the transparency to witness mTLS client) |
| `services.<svc>.egressTargets` | in-cluster NetworkPolicy egress rules that use the target Service port unless the entry specifies a port |
| `services.<svc>.extraEgress` | extra NetworkPolicy egress rules (e.g. the signer endpoints below) |
| `services.<svc>.trustedProxyCidrsEnv` | An exposed service that resolves forwarded client addresses names the launcher variable that receives the ingress peer CIDRs. An enabled exposure requires a nonempty list. Production refuses `/0`. Selfcare's nginx launcher takes one CIDR in `BGOW_SELFCARE_TRUSTED_INGRESS_CIDR` from `global.ingress.selfcareTrustedProxyCidr`. Use the narrowest CIDR covering the controller pod subnets. The selfcare NetworkPolicy selects the ingress controller pods. |
| `services.<svc>.trustedProxyCidrsExemptReason` | Required instead of a proxy variable for the reviewed exemptions in trust-publication, status-service, rp-registry and catalogue. Trust publication uses the socket peer with the chart's refresh proxy setting unset. |

When a generated Secret name exceeds 63 characters, the chart shortens its release prefix and
adds eight hex digits from the SHA-256 of the full name before the service and purpose suffix.
Use the Secret references from `helm template` when provisioning Secrets for a long release prefix.
The default selfcare and transparency upstream URLs use their target Services' rendered names
and ports.

Wallet Provider, PID Provider, Attestation Provider, Verifier and Operator Portal read
`BGOW_WP_TRUSTED_PROXY_CIDRS`, `BGOW_PID_TRUSTED_PROXY_CIDRS`,
`BGOW_ATTEST_TRUSTED_PROXY_CIDRS`, `BGOW_VERIFIER_TRUSTED_PROXY_CIDRS` and
`OPERATOR_TRUSTED_PROXY_CIDRS`, respectively. Selfcare receives the separately configured
single CIDR. Catalogue, Status Service and RP Registry declare explicit exemptions. Trust
Publication uses the socket peer when its optional refresh proxy IP is unset.
The public trust archive starts with `BGOW_TRUST_READ_ONLY=true`. The chart mounts all 5 sealed
archive files (`bootstrap.jws`, `bootstrap-signer.spki`, `projection-chain.json`,
`time-chain.json`, and `time-chain.json.prepared-final`) from an encrypted `ReadWriteMany`
PersistentVolumeClaim (`<fullname>-trust-publication-archive`) mounted strictly `readOnly: true`
on every pod volume and container `volumeMount`, backed by the dedicated KMS-encrypted Amazon EFS
CSI StorageClass `global.trustArchiveStorageClass` (`bgow-efs-encrypted`, `efs.csi.aws.com` with
`mountOptions: [tls]` and `gidRangeEnd > gidRangeStart` (`10001`..`10100`) — AWS EFS CSI rejects
`ReadOnlyMany` on dynamic access-point provisioning, AWS EBS `gp3` supports `ReadWriteOnce` only,
and a Kubernetes Secret hits the 1 MiB etcd ceiling),
and supplies the archive file paths in `env` alongside `BGOW_TRUST_RUN_ID` and
`BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256` in the environment Secret. Only cluster DNS egress
is allowed for this workload.

Both `pid-provider` and `attestation-provider` receive `BGOW_WP_INTERNAL_BASE_URL` over `https://`
pointing to `wallet-provider`'s dedicated internal TLS 1.3 + mTLS listener port (`8444`,
`BGOW_WP_INTERNAL_PORT=8444`, `BGOW_WP_INTERNAL_TLS_ENABLED=true`, excluded from public Ingress),
mount internal TLS client certificates (`BGOW_INTERNAL_TLS_CA_FILE`, `BGOW_INTERNAL_TLS_CERT_FILE`,
`BGOW_INTERNAL_TLS_KEY_FILE`), require `BGOW_WP_ISSUER_CALLBACK_SECRET` in their environment
Secrets, and carry bidirectional NetworkPolicies allowing TCP `8444` to `wallet-provider` for
issuer nonce callbacks.
The RP Registry sets `BGOW_RPREG_PROFILE_ID=synthetic-full-v1` and its environment Secret
includes the mandatory distinct MAKER and CHECKER registrar keys and subjects
(`BGOW_RPREG_MAKER_KEY_ID`, `BGOW_RPREG_MAKER_PUBLIC_KEY_X509`, `BGOW_RPREG_MAKER_SUBJECT`,
`BGOW_RPREG_CHECKER_KEY_ID`, `BGOW_RPREG_CHECKER_PUBLIC_KEY_X509`, `BGOW_RPREG_CHECKER_SUBJECT`).

The PID Provider environment Secret includes `BGOW_PID_IDENTITY_MODE`.
The Validation Service environment Secret includes `BGOW_VAL_EHIC_SIGNER_SPKI_FILES`,
a comma-separated list of mounted EHIC signer public-key files. Provision the accompanying
issuer and trust inputs before enabling EHIC validation.
`BGOW_CATALOGUE_ALLOW_NON_LOOPBACK`, `BGOW_PREG_ALLOW_NON_LOOPBACK` and
`BGOW_INCIDENT_ALLOW_NON_LOOPBACK` default to `false`. Set the relevant flag to `true`
with a non-loopback bind address only when the authenticated TLS edge is in place.

Platform variables are always set:

- `BGOW_ENVIRONMENT`, `BGOW_SERVICE_NAME`, `TZ` and `SPIFFE_ENDPOINT_SOCKET`/`SPIFFE_TRUST_DOMAIN`.
- For HSM services only: `BGOW_HSM_*` (provider, cluster, SunPKCS11 config paths, PIN file).

## Service readiness and signing custody

| Service | Production | Workload | Signer / key custody |
| --- | --- | --- | --- |
| wallet-provider | **pending** | Deployment + HPA | OPS-KEYS (`BGOW_WP_OPS_KEYS_URL` -> the `ops-keys` Service, egress allowed on 8443); no HSM access. Pending: the current main calls an HTTP `/v1/sign` API, while `ops-keys` serves only the `BrokerMain` mutual-TLS binary RPC; and `ops-keys` itself is pending |
| ops-keys | **pending** | **StatefulSet (1)** | the `BrokerMain` PKCS#11 broker on the main HSM cluster (per-domain CloudHSM CUs per `hsm-slots.yaml`); mutual-TLS broker RPC on 8443, ingress only from wallet-provider, status-service and attestation-provider. Pending: see the prerequisites below |
| ops-keys-witness-{release-operator,independent-review,audit} | **pending** | **StatefulSet (1 each)** | 3 independently credentialed witness `BrokerMain` PKCS#11 brokers on the independent `NON_FIPS` `hsm2m.medium` witness HSM cluster (`hsmCluster: witness`, distinct `BGOW_BROKER_DOMAIN`, ServiceAccount SPIFFE ID, CU PIN, and paired P-256 ES256 + Ed25519 C2SP keys); ingress only from `witness-service` on TCP 8443 |
| trust-publication | ready | Deployment + HPA | none at runtime (verified read-only encrypted PVC archive with all 5 files including `.prepared-final`); publication signing is offline |
| operator-portal | **pending** | Deployment + HPA | none (`SYNTHETIC_FULL_V1`-only portal; disabled in production values) |
| selfcare-portal | **pending** | Deployment + HPA | Requires a production-ready wallet-provider Service as its nginx upstream |
| rp-registry | ready | **StatefulSet (1)** | remote HTTPS projection signer (`BGOW_RPREG_PROJECTION_SIGN_URI`) |
| transparency-service | ready | **StatefulSet (1)** | none in the current main (forwards releases to the witness over mTLS); not exposed through the shared ingress (see below) |
| witness-service | ready | **StatefulSet (1)** | none in the current main; direct HSM access is reserved for the independent witness `OPS-KEYS` broker (`ops-keys-witness`) |
| pid-provider | **pending** | Deployment | issuer keys arrive as raw PKCS#8/DER env material, not HSM/OPS-KEYS custody |
| attestation-provider | **pending** | Deployment | listener binds loopback only; edge TLS comes from inline DER env |
| status-service | **pending** | Deployment | `ProductionStatusRuntime.load()` refuses to compose a production runtime |
| validation-service | **pending** | Deployment | Needs a pinned image, authenticated TLS edge and mounted issuer trust material |
| verifier | **pending** | Deployment | Needs a pinned image, co-located TLS edge for the loopback launcher, RP access credentials and issuer trust |
| catalogue | **pending** | Deployment | Needs a pinned image, authenticated TLS edge, mounted signed catalogue and verification keys |
| provider-registry | **pending** | Deployment | Needs a pinned image, authenticated TLS edge and the catalogue connector credentials and trust material |
| incident-orchestration | **pending** | Deployment | Needs a pinned image, authenticated TLS edge, workload credentials and durable incident state |
| wallet-unit-services | **pending** | n/a | No deployable service launcher |

`ops-keys` and `wallet-provider` are `productionReady: false` (and `enabled: false` in
`values-production.yaml`) until every one of these prerequisites holds:

1. **Broker RPC client alignment**: wallet-provider (and the other callers) speak the
   mutual-TLS binary broker RPC on 8443 instead of the HTTP `/v1/sign` API.
2. **`bootstrap-retired` init step**: normal mode refuses to start unless
   `<BGOW_BROKER_STATE_DIR>/bootstrap-retired` exists (written once the first live SPIRE SVID
   is issued); the chart has no init step or ceremony hook that produces it yet.
3. **SPIFFE ID layout alignment**: the broker requires `spiffe://<td>/ops-keys` for itself and
   `spiffe://<td>/<owner>` for callers, while SPIRE and `hsm-slots.yaml` use
   `spiffe://<td>/ns/<ns>/sa/<sa>`.
4. **Automated SVID rotation**: the broker TLS keystore (`BGOW_TLS_KEYSTORE`) must be rotated
   automatically with X.509-SVIDs of less than 24 h lifetime.

The OPS-KEYS PKCS#11 broker (`infra/key-management`, `BrokerMain`, service `ops-keys`) is the
only process that holds HSM sessions for the OPS-KEYS catalogue. It authenticates callers by
SPIFFE X.509-SVID. Operator approvals are four-eyes, role-pinned per subject (`MAKER`,
`CHECKER`, `KEY_CUSTODIAN`) in the approval-keys file; the broker refuses to start when a
pinned key has no role pin. Status reads (op 8) are limited to the key's owner identity or the
run manager. Its deployment configuration:

- `BGOW_PKCS11_LIBRARY` (the certified `global.hsm.libraryPath`), `BGOW_PKCS11_LIBRARY_SHA256`,
  `BGOW_PKCS11_SLOT` and `BGOW_PKCS11_TOKEN_LABEL` select the module and token. The pinned
  SoftHSM module is the default only in a recognized non-production environment (or when
  `BGOW_ENVIRONMENT` is unset on a standalone broker) and
  `BGOW_HSM_FORBID_SOFTHSM` is not `true`. Production, or `BGOW_HSM_FORBID_SOFTHSM=true` (which
  the chart renders on every HSM pod), refuses an absent library and any SoftHSM module; a
  value other than `true`/`false` refuses the start.
- `BGOW_SPIFFE_TRUST_DOMAIN` (`global.spire.trustDomain`) is required in production.
  The broker recognizes `production` and `prod` case-insensitively and rejects unknown environment names.
- Mounted secrets (`<fullname>-ops-keys-broker`, the HSM PIN) may be mode `0400`, `0440` or
  `0600`, including the Kubernetes atomic-writer symlink layout.
- Every broker RPC has a 30 s total deadline (in addition to the per-read timeout).

### Transparency log public read path

transparency-service requires mutual TLS on every connection, so it is not routed through
the shared ingress (`ingress.exposed: false`). To serve the log publicly, run a dedicated
read-only edge proxy that:

1. terminates public TLS 1.3 with its own certificate;
2. authenticates to transparency-service with its own mTLS client certificate, whose SAN is
   listed in `BGOW_TLS_ALLOWED_CLIENT_SANS`;
3. forwards only `GET` requests for checkpoints, tiles and entries, and rejects `POST /release`
   and every other method or path.

Allow the proxy with `allowedIngressServices` (in-namespace) or an `extraEgress`/ingress rule
scoped to its pods.

Pending services are `enabled: false` in production, and `productionReady: false` makes
rendering fail if one is enabled there. Staging may enable them for integration work.
The chart rejects HTTP(S) upstreams that point to a disabled in-release Service.
Selfcare sets its nginx host allowlist from `services.selfcare-portal.ingress.host`.

## Single-writer StatefulSets

transparency-service, witness-service, rp-registry and ops-keys keep append-only logs,
archives, registry or key-lifecycle state on a local filesystem. They render as a StatefulSet with these properties:

- `replicas: 1`, `OrderedReady`, and a governing headless Service `<svc>-headless`.
- No HPA and no PDB.
- A `volumeClaimTemplates` entry `data` (RWO), from the StorageClass
  `global.persistence.storageClassName`, mounted at `persistence.mountPath`.
- `persistentVolumeClaimRetentionPolicy: Retain`.

The StorageClass (`templates/storageclass.yaml`) uses the EBS CSI driver (`gp3`,
`encrypted: "true"`, `Retain`, `WaitForFirstConsumer`). In production it uses the
customer-managed KMS key from `terraform output kubernetes_pv_kms_key_arn`. Never scale
these services horizontally: a second writer would fork the log.

## HSM model

`global.hsm.provider` selects the slot model. It is reconciled with
`infra/deploy/hsm/hsm-slots.yaml`:

- **`cloudhsm`** (AWS CloudHSM v2, the Terraform default). Each cluster exposes one slot, so
  every SunPKCS11 config uses `slotListIndex = 0`. Isolation comes from a per-service Crypto
  User: the `<fullname>-<svc>-hsm-pin` Secret holds `<cu>:<password>`.
  - The chart renders the SDK 5 `cloudhsm-pkcs11.cfg` from `global.hsm.endpoints` for the main
    cluster, or from `global.hsm.witness.endpoints` for witness-service.
  - `witness-service` uses `hsmCluster: witness`. Set `global.hsm.witness.clusterCidrs` to
    the witness ENI `/32`s from Terraform and `global.hsm.witness.podSecurityGroupId` to
    `witness_pod_security_group_id`. The chart's EKS SecurityGroupPolicy binds the dedicated
    group to the witness pods. On a new release, install with `services.witness-service.enabled=false`,
    `services.transparency-service.enabled=false` and the group ID populated so the policy exists
    before the first witness pod is admitted. Enable both services in the next Helm upgrade.
    The node SG permits transport to the dedicated witness subnet CIDRs. CloudHSM ingress
    and witness pod egress require the paired witness security groups. [EKS Security Groups per Pod](https://docs.aws.amazon.com/eks/latest/best-practices/sgpp.html)
- **`partitioned`** (Luna/Utimaco/Entrust). `slotListIndex = hsmSlots[].slotIndex`, which
  must be in `0..8`, and one partition cannot map to two slot names.

The vendor PKCS#11 client is **not** read from a shared volume. An initContainer runs from
the digest-pinned `global.hsm.client.image` and copies `client.installRoot` into a
memory-backed `emptyDir`. The service mounts that copy read-only at the same path. Runtime
configurations never enable `CKM_EC_KEY_PAIR_GEN`: keys are generated only in the key
ceremony.

## Ingress: Gateway API migration (ingress-nginx end of life)

The community ingress-nginx controller is retired upstream; best-effort maintenance ended
in March 2026. While it is still in use:

- `templates/ingress.yaml` renders `networking.k8s.io/v1` Ingress objects, with
  `backend-protocol: HTTPS` for services that terminate TLS in-process.
- The chart no longer edits the shared controller ConfigMap by default
  (`global.ingress.manageControllerConfigMap: false`). Enable that only for a controller this
  release owns exclusively.

Migration path:

1. Install a Gateway API implementation with **Gateway API `>= v1.2` experimental channel CRDs**
   (pinned in `global.ingress.gatewayApi.crdVersion: "v1.2.1"` and `channel: "experimental"`, or
   **Gateway API `v1.4+`** where `BackendTLSPolicy` graduated to `gateway.networking.k8s.io/v1` in
   the standard channel while `HTTPRouteRule.sessionPersistence` remains in the **experimental**
   channel) and a `Gateway` with a TLS 1.3-only HTTPS listener: by default
   `bgow-gateway/bgow-gateway`, section `https`. Standard-channel CRDs (including `v1.4.0` standard)
   do **not** install experimental `HTTPRouteRule.sessionPersistence` fields, so any route requiring
   `sessionPersistence` fails closed unless `channel: "experimental"`.
2. Point `global.networkPolicy.ingressControllerNamespace` and
   `global.networkPolicy.ingressControllerPodSelector` at the gateway's proxy pods.
   Give those pods egress to the workload namespace on the TCP ports in
   `global.networkPolicy.ingressAllowedPorts`.
3. Set `global.ingress.gatewayApi.enabled: true` (with `crdVersion`, `channel`,
   `sessionPersistenceSupported: true`, and `backendMtlsClientCertRef`). The chart then renders
   `gateway.networking.k8s.io/v1` `HTTPRoute` objects (with HSTS, security headers, and
   `sessionPersistence` where required under `channel: experimental`) and `BackendTLSPolicy` objects
   (`gateway.networking.k8s.io/v1` when `crdVersion >= v1.4.0`, or
   `gateway.networking.k8s.io/v1alpha3` for `v1.2.x`/`v1.3.x` experimental) for every
   `backendProtocol: HTTPS` service instead of `Ingress` objects.
4. For mutual TLS to backends that enforce client authentication — specifically the 5 operator
   portal BFF modules (`OPERATOR_TLS_CLIENT_AUTH=require`) — configure the `Gateway` backend
   client identity via `Gateway.spec.backendTLS.clientCertificateRef` (Gateway API backend mTLS
   spec, or the controller's equivalent `ClientTrafficPolicy`) referencing the Secret named in
   `global.ingress.gatewayApi.backendMtlsClientCertRef` (`bgow-gateway/bgow-operator-backend-client`),
   populated with a client TLS certificate and private key issued by the operator BFF's
   `OPERATOR_TLS_CLIENT_CA_FILE`. Pair it with the chart's rendered `BackendTLSPolicy` (verifying
   each backend Service's DNS SAN and issuing CA) so backend connections are mutually authenticated
   over TLS 1.3.

## Networking

- A default-deny NetworkPolicy, plus one policy per service: ingress from the
  ingress/gateway pods, monitoring and declared callers; egress to DNS, declared services,
  PostgreSQL CIDRs, the service's HSM cluster CIDRs and ports, optional external HTTPS, and
  `extraEgress`.
- Enforcement needs the VPC CNI network policy agent. Terraform installs the managed
  `vpc-cni` add-on with `enableNetworkPolicy=true`, in `standard` enforcing mode until
  `platform_network_policies_installed = true` switches it to `strict`.
- Before `strict` is enabled, apply `infra/deploy/k8s/platform-network-policies.yaml`
  (CoreDNS, EBS CSI, ingress-nginx, SPIRE, cert-manager and Prometheus). The two-step
  procedure is in `infra/deploy/README.md`; install this chart after the second step.
- Pods select `kubernetes.io/arch: amd64` nodes (`m7i.xlarge`, `AL2023_x86_64_STANDARD`).
