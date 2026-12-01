# BG Open Wallet Production Hardware HSM Operations Runbook

## 1. Strict Prohibition of SoftHSM in Production and Staging

SoftHSM (`libsofthsm2.so`) is **strictly prohibited** in staging and production environments.
Software-emulated PKCS#11 tokens do not provide tamper-resistant key custody or eIDAS 2.0 / ARF assurance.

Enforcement layers:
1. **Helm Chart Guard (`templates/_helpers.tpl`)**: `bg-open-wallet.validateHsmPolicy` aborts template rendering (`fail`) if `global.hsm.softHsmEnabled` is `true`, if `global.hsm.mode != "pkcs11"`, or if `global.hsm.libraryPath` contains `softhsm`.
2. **Terraform Validation (`infra/deploy/terraform/variables.tf` and `modules/hsm-pkcs11/main.tf`)**: rejects any `hsm_vendor_type` / `hsm_type` matching `soft`.
3. **PKCS#11 Slot Policy (`hsm-slots.yaml`)**: explicitly allowlists only certified hardware PKCS#11 libraries:
   - Thales Luna Network HSM (`libCryptoki2_64.so`)
   - Utimaco SecurityServer (`libcs_pkcs11_R3.so`)
   - Entrust nShield (`libcknfast.so`)
   - YubiHSM 2 (`yubihsm_pkcs11.so`)

All production HSM appliances MUST hold active **FIPS 140-3 Level 3** and/or **Common Criteria EAL4+ (EN 419 221-5)** certification.

---

## 2. Dual-Control & M-of-N Quorum Policy

No single operator, administrator, or automated pipeline may unilaterally initialize a partition, export a backup cloning key, generate a root/CA signing key, or alter HSM policy.

| Role | Quorum | Scope |
| --- | --- | --- |
| Security Officers (SO / HSM Admin) | **3-of-5** smartcards / PED keys | HSM appliance initialization, cloning domain binding, partition creation, firmware verification, zeroization |
| Crypto Officers (CO) — Issuance & Status | **2-of-4** smartcards / PED keys | Key generation & rotation for `pid-issuer`, `mdl-ehic-issuer`, `wua-ka-signer`, `status-list-signer` |
| Crypto Officers (CO) — Trust & CA Roots | **3-of-5** smartcards / PED keys | Key generation, CSR signing, and rotation for `trust-lote-signer`, `rp-access-ca`, `rp-registration-ca` |
| Independent Witness & Auditor | **2** named witnesses | Ceremony script verification, hash attestation, tamper-evident bag sealing |

All quorum shares MUST be stored in physically separate Class-3 safes across at least two geographically distinct Bulgarian sovereign facilities, sealed in serialized tamper-evident envelopes.

---

## 3. Production Key Ceremony Procedure

1. **Pre-Ceremony Verification**:
   - Verify HSM physical tamper seals, serial numbers, and signed firmware digests against vendor out-of-band checksums.
   - Confirm ceremony room network isolation and dual-camera/written audit logging.
   - Verify the ceremony script hash and slot manifest (`hsm-slots.yaml`) with both witnesses.
2. **Cluster & Partition Initialization**:
   - Initialize primary and standby HSM appliances in FIPS-approved mode with the **3-of-5** SO quorum.
   - Bind the hardware cloning domain using split-knowledge domain keys.
   - Provision the 7 isolated PKCS#11 partitions declared in `hsm-slots.yaml` (slots `0..6`).
3. **Non-Extractable Key Generation**:
   - Generate all ECDSA signing keypairs **inside the HSM hardware boundary** via `CKM_EC_KEY_PAIR_GEN`.
   - Enforce mandatory PKCS#11 attributes on every private key object:
     - `CKA_TOKEN = true`
     - `CKA_PRIVATE = true`
     - `CKA_SENSITIVE = true`
     - `CKA_EXTRACTABLE = false`
     - `CKA_MODIFIABLE = false`
     - `CKA_COPYABLE = false`
   - Export only the public key / PKCS#10 CSR and SHA-256 SubjectPublicKeyInfo fingerprint for CA certification and Trust List (LoTE) publication.
4. **Workload Binding**:
   - Enroll each Kubernetes microservice's SPIFFE/mTLS client certificate onto **only** its authorized partition(s) per `authorized_spiffe_ids` in `hsm-slots.yaml`.
   - Record ceremony transcript, public key fingerprints, and witness signatures in the immutable evidence archive.

---

## 4. Encrypted Backup, Disaster Recovery & Key Rotation

- **Hardware-to-Hardware Encrypted Backup**:
  - Partition backups MUST be performed strictly via the HSM vendor's hardware cloning protocol onto FIPS 140-3 Level 3 backup HSM tokens under **3-of-5** SO quorum.
  - Plaintext key export (`CKA_EXTRACTABLE = true`) is permanently disabled at the HSM policy level.
  - Backup HSM tokens are stored offline in geographically separated sovereign vaults (minimum 250 km separation) and tested semi-annually in an isolated DR rehearsal cluster.
- **High Availability & Failover**:
  - Production clusters run a minimum of **2 active HSM appliances** across distinct Availability Zones (`hsm_node_count >= 2` in Terraform), synchronized over isolated inter-HSM VLANs (TCP 2223–2225).
  - SunPKCS11 client pods connect via HA slot groups over mTLS (TCP 1792) with automatic session failover and zero single-node dependency.
- **Scheduled & Emergency Key Rotation**:
  - Routine rotation occurs at least 30 days prior to the `rotation_period_days` window in `hsm-slots.yaml` using overlapping publish-before-sign validity windows.
  - Suspected compromise triggers immediate dual-control revocation of the affected certificate/LoTE entry, partition lockout, emergency key ceremony, and transparent publication to `transparency-service` and `status-service`.
