# BG Open Wallet Production Hardware HSM Operations Runbook

The `trust-lote-signer` is held by the offline publisher under
`cu_bgow_trust_pub`. The signing ceremony publishes the signed archive
for the reader. The public trust workload has no runtime HSM identity.

## 1. Strict Prohibition of SoftHSM in Production and Staging

SoftHSM (`libsofthsm2.so`) is **strictly prohibited** in staging and production environments.
Software-emulated PKCS#11 tokens do not provide tamper-resistant key custody or eIDAS 2.0 / ARF assurance.

Enforcement layers:
1. **Helm Chart Guard (`templates/_helpers.tpl`)**: `bg-open-wallet.validateHsmPolicy` aborts template rendering (`fail`) if `global.hsm.softHsmEnabled` is `true`, if `global.hsm.forbidSoftHsm` is not `true`, if `global.hsm.mode != "pkcs11"`, or if `global.hsm.libraryPath` is not in the exact certified hardware PKCS#11 allowlist.
2. **Terraform Validation (`infra/deploy/terraform/variables.tf` and `modules/hsm-pkcs11/main.tf`)**: rejects any `hsm_vendor_type` / `hsm_type` matching `soft`.
3. **PKCS#11 Slot Policy (`hsm-slots.yaml`)**: explicitly allowlists only certified FIPS 140-3 Level 3 / Common Criteria EAL4+ hardware PKCS#11 libraries:
   - AWS CloudHSM v2 (`/opt/cloudhsm/lib/libcloudhsm_pkcs11.so`, TCP `2223-2225` — Terraform-provisioned default)
   - Thales Luna Network HSM (`/opt/hsm/lib/libCryptoki2_64.so`, TCP `1792` — on-premises sovereign cluster)
   - Utimaco SecurityServer (`/opt/hsm/lib/libcs_pkcs11_R3.so`, TCP `3001` — on-premises sovereign cluster)
   - Entrust nShield (`/opt/hsm/lib/libcknfast.so`, TCP `9004` — on-premises sovereign cluster)

All production HSM appliances MUST hold active **FIPS 140-3 Level 3** and/or **Common Criteria EAL4+ (EN 419 221-5)** certification. Non-FIPS-140-3-Level-3 USB/form-factor tokens (such as YubiHSM 2) are excluded from the production allowlist.

---

## 2. Dual-Control & M-of-N Quorum Policy

No single operator, administrator, or automated pipeline may unilaterally initialize a partition, export a backup cloning key, generate a root/CA signing key, or alter HSM policy.

The quorum mechanism depends on the HSM family. The `quorum_policy` values in `hsm-slots.yaml` are the M-of-N thresholds; how they are enforced differs:

| HSM family | Security-officer quorum (`security_officer`) | Key-custodian quorum (`crypto_officer`) |
| --- | --- | --- |
| **AWS CloudHSM v2** (default) | **Quorum authentication (M of N)** on the cluster's **Crypto Officer (CO / admin)** users, configured with the CloudHSM CLI (`quorum token-sign set-quorum-value`), each CO holding its own registered token-signing key pair. Covers user management (create/delete/change CU), cluster-wide policy and the activation/admin operations. There are no PED keys or smartcards. | Each key is owned by exactly one dedicated **Crypto User (CU)** per key domain. Ceremony keys are generated with the CloudHSM CLI key **management** quorum (`--manage-key-quorum-value`), so changing, sharing or deleting the key needs M-of-N token-signed approvals from registered custodians; signing at runtime by the owning CU needs no quorum. CU passwords are generated and recorded under dual control. |
| **Partitioned appliances** (Thales Luna / Utimaco / Entrust nShield) | Vendor M-of-N physical credentials (Luna PED keys, Utimaco smartcards, nShield ACS cards), **3-of-5** | Partition Crypto Officer M-of-N credentials (**2-of-4** for issuance/status/transparency keys, **3-of-5** for trust and CA roots) |

| Role | Quorum | Scope |
| --- | --- | --- |
| Security Officers (CloudHSM CO quorum / appliance SO) | **3-of-5** | Cluster/appliance initialization and activation, user (CU) management, cloning-domain binding (appliances), partition creation (appliances), firmware verification, zeroization |
| Key custodians — Issuance, Status & Transparency | **2-of-4** | Key generation & rotation for `pid-issuer`, `mdl-ehic-issuer`, `wua-ka-signer`, `status-list-signer`, `transparency-log`, `witness-cosigner` |
| Key custodians — Trust & CA Roots | **3-of-5** | Key generation, CSR signing, and rotation for `trust-lote-signer`, `rp-access-ca`, `rp-registration-ca` |
| Independent Witness & Auditor | **2** named witnesses | Ceremony script verification, hash attestation, tamper-evident bag sealing |

All quorum credentials (CloudHSM CO token-signing private keys and password shares, or appliance PED keys/smartcards) MUST be stored in physically separate Class-3 safes across at least two geographically distinct Bulgarian sovereign facilities, sealed in serialized tamper-evident envelopes.

---

## 3. Production Key Ceremony & Cluster Bootstrap Procedure

1. **Pre-Ceremony Verification**:
   - Verify HSM physical tamper seals, serial numbers, and signed firmware digests against vendor out-of-band checksums (or AWS CloudHSM v2 cluster CSR and hardware attestation certificate chain).
   - Confirm ceremony room network isolation and dual-camera/written audit logging.
   - Verify the ceremony script hash and slot manifest (`hsm-slots.yaml`) with both witnesses.
2. **Cluster & Partition Initialization**:
   - **AWS CloudHSM v2 two-step bootstrap** (two independent clusters, main and witness):
     1. Apply Terraform with `hsm_node_count = 1`, `witness_hsm_node_count = 1` and `allow_single_hsm_bootstrap = true`. An uninitialized CloudHSM v2 cluster accepts exactly one HSM, and the production guard in `variables.tf` refuses a single-HSM main **or** witness cluster unless that opt-in is set.
     2. For EACH cluster, download the cluster CSR (`aws cloudhsmv2 describe-clusters` → `Certificates.ClusterCsr`), verify the AWS and manufacturer hardware attestation chain, sign the CSR with the sovereign root ceremony CA, and run `aws cloudhsmv2 initialize-cluster` with the signed certificate and trust anchor.
     3. Activate each cluster with the CloudHSM CLI (`cluster activate`), which sets the initial admin (CO) password; register each CO's token-signing key and set the CO quorum value (3-of-5). The witness cluster gets its own CO set, which never overlaps with the main cluster's CO set.
     4. Create the per-service Crypto Users (one per key domain, see below) under quorum.
     5. Set backup retention out-of-band on both clusters (see section 4).
     6. Raise `hsm_node_count` (main) and `witness_hsm_node_count` (witness) to `>= 2` (2 or 3, spread across AZs), set `allow_single_hsm_bootstrap = false`, and re-apply Terraform before any production traffic. `witness_hsm_node_count` scales ONLY the independent witness cluster (`aws_cloudhsm_v2_hsm.witness_nodes`), and its HSMs are placed starting one subnet/AZ offset from the main cluster's nodes.
   - **AWS CloudHSM v2 slot model**: a cluster exposes exactly one PKCS#11 slot, so every rendered SunPKCS11 configuration uses `slotListIndex = 0`. AWS CloudHSM usernames permit only ASCII letters, digits and underscores up to 31 characters (`^[A-Za-z0-9_]{1,31}$`; hyphens are rejected by CloudHSM). Every distinct key domain in `hsm-slots.yaml` is isolated by creating its own dedicated **per-domain Crypto User (CU)** (`cloudhsm_crypto_users`, strictly one unique CU per key domain — never shared across distinct domains: `cu_bgow_pid_issuer`, `cu_bgow_attest_issuer`, `cu_bgow_wua_ka`, `cu_bgow_trust_pub`, `cu_bgow_rp_access_ca`, `cu_bgow_rp_reg_ca`, `cu_bgow_status_list`, `cu_bgow_tlog`), generating each key under its owning domain CU, and never sharing keys between CUs. Each domain's PIN Secret holds only its own `<cu>:<password>`. The three independent witness domains (`witness-release-operator`, `witness-independent-review`, `witness-audit`, matching `infra/key-management/catalogue.json`) exist ONLY on the independent witness cluster (`hsm_cluster: witness`, provisioned as `hsm2m.medium` in `NON_FIPS` mode because AWS CloudHSM v2 supports Ed25519/`CKM_CLOUDHSM_EDDSA` signing ONLY on non-FIPS `hsm2m.medium` via Client SDK 5, while the main cluster remains `mode = "FIPS"`), each with its own dedicated CU (`cu_bgow_wit_release`, `cu_bgow_wit_review`, `cu_bgow_wit_audit`), its own independently credentialed witness broker workload SPIFFE identity (`bgow-ops-keys-witness-release-operator`, `bgow-ops-keys-witness-independent-review`, `bgow-ops-keys-witness-audit`), and paired P-256 (`ES256`) + Ed25519 (`CKM_CLOUDHSM_EDDSA` on CloudHSM / `CKM_EDDSA` on partitioned HSMs, C2SP v1.0.1 type-`0x04`) keys; the witness cluster has separate CO credentials, cluster CA, security group and backups, so a compromise of the main cluster or another witness domain cannot forge cosignatures.
   - **On-premises sovereign HSM** (partitioned appliances only): Initialize primary and standby HSM appliances in FIPS-approved mode with the vendor **3-of-5** SO credentials and bind the hardware cloning domain using split-knowledge domain keys.
   - **Partitioned HSMs** (Luna/Utimaco/Entrust): provision the 11 isolated PKCS#11 partitions declared in `hsm-slots.yaml` (`slot_index` `0..10`, used directly as `slotListIndex`). **CloudHSM**: create the per-domain CUs instead (`slot_index` is then only a manifest ordinal).
3. **Non-Extractable Key Generation**:
   - Generate all ECDSA signing keypairs **inside the HSM hardware boundary** via `CKM_EC_KEY_PAIR_GEN` using the ceremony tooling only. Runtime service configurations (`pkcs11-production.cfg.tmpl`, the Helm `hsm-configmap.yaml`) deliberately do not enable `CKM_EC_KEY_PAIR_GEN`.
   - Enforce mandatory PKCS#11 attributes on every private key object:
     - `CKA_TOKEN = true`
     - `CKA_PRIVATE = true`
     - `CKA_SENSITIVE = true`
     - `CKA_EXTRACTABLE = false`
     - `CKA_MODIFIABLE = false`
     - `CKA_COPYABLE = false`
   - Export only the public key / PKCS#10 CSR and SHA-256 SubjectPublicKeyInfo fingerprint for CA certification and Trust List (LoTE) publication.
4. **Per-Service Workload Identity Binding (SPIRE X.509-SVID)**:
   - Private keys for HSM mTLS authentication MUST NEVER be generated or stored in `terraform.tfstate`.
   - Issue per-service short-lived SPIRE X.509-SVIDs (or dedicated per-service Kubernetes Secrets `<release>-<service>-hsm-mtls` mounted with `defaultMode: 0440` for `fsGroup: 10001`) matching `authorized_spiffe_ids` in `hsm-slots.yaml`.
   - Enroll each microservice's identity onto **only** its authorized partition(s); never share a single client certificate across services.
   - Record ceremony transcript, public key fingerprints, and witness signatures in the immutable evidence archive.

---

## 4. Encrypted Backup, Disaster Recovery & Key Rotation

- **Hardware-to-Hardware Encrypted Backup**:
  - Partitioned appliances: backups MUST be performed strictly via the HSM vendor's hardware cloning protocol onto FIPS 140-3 Level 3 backup HSM tokens under **3-of-5** SO quorum.
  - AWS CloudHSM v2: the service takes automatic encrypted cluster backups (encrypted under keys that never leave the HSM hardware). **Terraform does NOT set the retention**: the `aws_cloudhsm_v2_cluster` resource of the pinned `hashicorp/aws` provider has no backup-retention argument, so retention is set out-of-band, under dual control, on BOTH clusters immediately after creation and verified at every audit:

    ```sh
    aws cloudhsmv2 modify-cluster --cluster-id <hsm_cluster_id> \
      --backup-retention-policy Type=DAYS,Value=90
    aws cloudhsmv2 modify-cluster --cluster-id <witness_hsm_cluster_id> \
      --backup-retention-policy Type=DAYS,Value=90
    aws cloudhsmv2 describe-clusters --filters clusterIds=<id> \
      --query 'Clusters[].BackupRetentionPolicy'
    ```

    The cluster IDs are the Terraform outputs `hsm_cluster_id` and `witness_hsm_cluster_id`. Record the command transcript in the ceremony evidence archive.
  - Plaintext key export (`CKA_EXTRACTABLE = true`) is permanently disabled at the HSM policy level.
  - Backup HSM tokens are stored offline in geographically separated sovereign vaults (minimum 250 km separation) and tested semi-annually in an isolated DR rehearsal cluster.
- **High Availability & Failover**:
  - After initial cluster activation (`hsm_node_count = 1`, `witness_hsm_node_count = 1`, `allow_single_hsm_bootstrap = true`), production clusters MUST run a minimum of **2 active HSM appliances** across distinct Availability Zones in BOTH clusters (`hsm_node_count >= 2` and `witness_hsm_node_count >= 2`, `allow_single_hsm_bootstrap = false`).
  - SunPKCS11 client pods connect over mTLS (TCP `2223-2225` for AWS CloudHSM v2; TCP `1792` for on-prem Thales Luna) using per-service rendered ConfigMaps (`templates/hsm-configmap.yaml`) with automatic session failover and zero single-node dependency.
- **Scheduled & Emergency Key Rotation**:
  - Routine rotation occurs at least 30 days prior to the `rotation_period_days` window in `hsm-slots.yaml` using overlapping publish-before-sign validity windows.
  - Suspected compromise triggers immediate dual-control revocation of the affected certificate/LoTE entry, partition lockout, emergency key ceremony, and transparent publication to `transparency-service` and `status-service`.
