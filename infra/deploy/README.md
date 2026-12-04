# BGOW optional Kubernetes / AWS reference deployment inputs

> **Canonical production runtime baseline:** Per `docs/architecture/implementation-technology-stack.md`
> and `docs/components/ops-platform.md`, the canonical production application runtime target is
> **Rocky Linux 10 + Podman 5.8 + Quadlet/systemd + Ansible** (with embedded Docker Engine / Compose
> for the active synthetic campaign). Kubernetes, Helm, cert-manager and AWS EKS are explicitly
> excluded from the canonical production application baseline. The Terraform, Kubernetes and Helm
> manifests in `infra/deploy/` are maintained strictly as an **optional non-baseline reference overlay**
> for sovereign AWS EKS evaluation.

| Path | Content |
| --- | --- |
| `terraform/` | Optional non-baseline sovereign AWS reference overlay: VPC tiers, egress firewall, private EKS, PostgreSQL HA, CloudHSM (main and witness) |
| `k8s/platform-network-policies.yaml` | Default-deny + least-privilege NetworkPolicies for the platform namespaces (`kube-system`, `ingress-nginx`, `spire`, `cert-manager`, `monitoring`) |
| `helm/bg-open-wallet/` | Optional non-baseline Kubernetes workload chart (its own default-deny and per-service NetworkPolicies); see its `README.md` |
| `hsm/` | HSM slot manifest and PKCS#11 configuration templates |

`make verify-deploy` runs offline checks of the Terraform and Helm sources, including
negative tests, and warns when Terraform, Helm or the Terraform provider mirror is missing.
`make verify-deploy-strict` also requires both binaries and a local provider mirror. Set
`BGOW_TERRAFORM_PLUGIN_DIR` to the mirror location. Terraform validation runs in a
temporary directory with `terraform init -backend=false`.

For deployment, initialize the S3 backend with the environment's bucket, state key, region,
encryption and lock settings. The private EKS control plane uses API authentication. Use
EKS access entries to grant operator access.

## NetworkPolicy bootstrap (two steps)

Terraform installs the managed `vpc-cni` add-on with `enableNetworkPolicy=true`. Its enforcing
mode is controlled by `platform_network_policies_installed`:

| `platform_network_policies_installed` | `NETWORK_POLICY_ENFORCING_MODE` | Behaviour |
| --- | --- | --- |
| `false` (default) | `standard` | NetworkPolicies are enforced once programmed; pods without any policy keep working |
| `true` | `strict` | every pod is default-deny until a NetworkPolicy allows its traffic, including new pods before their policies are programmed |

Enabling `strict` before the platform namespaces carry policies would isolate CoreDNS, the EBS
and EFS CSI controllers, the ingress controller, SPIRE, cert-manager and Prometheus: DNS stops
resolving and no encrypted EBS or EFS archive volume can attach. So the cluster is brought up in
two steps:

1. **First apply (`standard`).** Run `terraform apply` with the default
   `platform_network_policies_installed = false`. Terraform installs the managed `vpc-cni`,
   `eks-pod-identity-agent`, `aws-ebs-csi-driver` (`ebs-csi-controller-sa`), and
   `aws-efs-csi-driver` (`efs-csi-controller-sa`, scoped strictly to the cluster's encrypted
   `trust_archive` EFS filesystem) EKS add-ons. Install the remaining platform components
   (edge ingress controller, SPIRE, cert-manager, monitoring), then apply the platform policies:

   ```sh
   kubectl apply --server-side -f infra/deploy/k8s/platform-network-policies.yaml
   kubectl -n kube-system get networkpolicy coredns ebs-csi-controller ebs-csi-node efs-csi-controller
   ```

   For the shared NGINX ingress controller, use a **pinned NGINX `>= 1.29.0` build with OpenSSL 3
   `pkcs11-provider`** (matching `docs/architecture/implementation-technology-stack.md` and
   `infra/key-management/Dockerfile.edge`; stock upstream `ingress-nginx` v1.15.1 ships NGINX 1.27.1,
   which does **not** support `ssl_certificate_key "store:pkcs11:..."` and MUST NOT be used with
   `edgeTlsCustody: hsm-edge`). Set the privacy-safe access format, TLS 1.3 + AES-GCM cipher suite
   restriction, `ssl-reject-handshake` (disabling nginx's default fake self-signed fallback
   certificate), and HSM-backed OpenSSL 3 `pkcs11-provider` edge TLS binding in the controller's
   installation values. Apply it to an existing controller before exposing workloads and retain it
   across controller upgrades.

   ```sh
   # Requires NGINX >= 1.29.0 with OpenSSL 3 pkcs11-provider (NOT stock ingress-nginx v1.15.1 / NGINX 1.27.1).
   kubectl -n ingress-nginx patch configmap ingress-nginx-controller --type merge \
     --patch '{"metadata":{"annotations":{"bgow.eudi.bg/edge-tls-min-nginx-version":"1.29.0"}},"data":{"log-format-upstream":"status=$status","allow-snippet-annotations":"false","annotations-risk-level":"High","ssl-protocols":"TLSv1.3","ssl-reject-handshake":"true","http-snippet":"ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;","server-snippet":"ssl_certificate /etc/bgow/edge-tls/fullchain.pem; ssl_certificate_key \"store:pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private\";","hsts":"true","hsts-max-age":"63072000","hsts-include-subdomains":"true","hsts-preload":"true"}}'
   ```

   Render and apply the StorageClass from the same chart, release name, namespace and
   values files you will use in step 2. First prepare the release image digest values and
   generate the Terraform output values, including the customer-managed PV KMS key ARN.

   ```sh
   helm template bgow infra/deploy/helm/bg-open-wallet --namespace bg-open-wallet \
     -f infra/deploy/helm/bg-open-wallet/values-production.yaml \
     -f release-image-digests.yaml -f terraform-outputs.yaml \
     --show-only templates/storageclass.yaml | kubectl apply --server-side -f -
   ```

   The rendered Helm ownership metadata lets step 2 adopt the StorageClass. Confirm DNS
   resolution from a test pod. Create a test PVC using `bgow-encrypted-gp3` and a test pod
   that mounts it. The StorageClass waits for a scheduled consumer. Confirm the claim
   binds and the pod can use the attached volume before proceeding. The API policy
   covers the dedicated EKS control-plane subnets and the Kubernetes API Service IP
   at `172.20.0.1`. If `vpc_cidr` or `availability_zones` differ from the defaults,
   update the subnet CIDR blocks in the manifest first.
2. **Second apply (`strict`).** Set `platform_network_policies_installed = true` and run
   `terraform apply` again; `terraform output kubernetes_network_policy_enforcing_mode` then
   reports `strict`. Install the Helm chart afterwards. Its default-deny and per-service
   policies cover the `bg-open-wallet` namespace.

Any later platform component (for example a Gateway API implementation in `bgow-gateway`) needs
its own NetworkPolicies **before** it is installed into a `strict` cluster. To roll back, set
`platform_network_policies_installed = false` and apply.

Run the `prometheus-node-exporter` DaemonSet in `monitoring` with `hostNetwork: false`
and have Prometheus scrape its pod endpoints on TCP 9100. Disable direct kubelet
and cAdvisor scrape targets on TCP 10250 for this layout. To enable them, place
nodes in dedicated subnets that cannot allocate workload pod IPs, then scope the
scrape policy to those node subnets. The default Terraform services subnets allocate
addresses for both workers and pods.
