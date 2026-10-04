# Synthetic transport owner lock

`synthetic-run-transport-v1.lock.json` is the accepted transport lock and
`transport-root.der` its exact public root sidecar. BGOW-001.85 produced both,
with the key-provider lock that binds them, by
`infra/key-management/owner_lock_producer.py produce` in one real FULL-selected
run; the lock keeps the schema owner constant BGOW-001.05. The exact-bytes
validator is `scripts/platform/transport_lock.py`. Its
`validate_accepted_owner_locks` admits this lock and then the key-provider lock
against the pinned images and the committed
`synthetic-run-transport-v1.receipts.json`, and refuses by name: a missing or
inexact pull receipt (`LOCK-RECEIPT`), a CoreDNS, Nginx edge, OpenBao, provider
image, module or plugin digest that differs from its pin (`LOCK-PIN`), a root
sidecar or manifest whose bytes the lock does not bind (`LOCK-BINDING`) and a
reversed owner order (`LOCK-ORDER`).

## Owner order

The documented owner order resolves the admission-order cycle between the two
locks. Every step runs in one run, inside its preparation gap, before its
`generated_at`:

1. The SPIRE bootstrap credential is used only for the first broker SVID; it
   is then destroyed and its endpoint disabled, and the manager holds its own
   normal `ops-platform` SPIFFE SVID. No transport operation runs earlier.
2. OPS-KEYS generates `transport-tls-edge-signer` in its isolated,
   non-extractable `transport-tls-edge` SoftHSM token under an OpenBao-generated
   PIN. `TransportRootCustody` self-signs the P-256 root for the selected
   horizon, certifies exactly that key's SPKI for the selected profile's exact
   authority list and seals; the root private key ends with that process.
3. The transport lock is written from that root and the pinned edge image,
   CoreDNS image and OpenSSL PKCS#11 provider module.
4. Only then is the key-provider lock materialized, from those exact
   transport-lock bytes (`transport_lock_sha256`). It cannot be produced first:
   `ProviderLockMaterializer` refuses absent or non-canonical transport bytes,
   and a provider lock without this transport lock, or binding other transport
   bytes, is refused (`LOCK-ORDER`; `ProviderLockAdmission` refuses it too).
5. Typed broker operation 13 binds the selected horizon and the key-provider
   lock digest into the broker's prospective state, refused for any identity
   other than the manager.

## Lifecycle and hand-off

The receipts' `production_run` records the committed run and its horizon. That
horizon is unsigned and prospective; it authorizes no ordinary traffic or
temporal decision. The run was never bootstrapped: its edge handshake smoke ran
only on an isolated internal network and finished before run start, and the
run, its edge key and both PINs were then torn down.

BGOW-001.86 owns the running DNS and edge and the run bootstrap. A root is
valid only from its own run start, so a run that does not sign exactly this
horizon cannot use this root and is rejected with its dependent inputs; such a
run produces its own root, edge material and both locks in this same order with
the same producer. The receipts name the CURRENT accepted producer set (the
BGOW-001.151 image set as re-emitted by BGOW-001.168, superseding the BGOW-001.151
broker digest) and the one CoreDNS 1.14.6 image pulled by digest by BGOW-001.85.

## Resolved schema obstacle (historical)

BGOW-001.05 recorded this schema obstacle, quoted here verbatim as history: "The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. The generator is in `packages/contracts`, outside this task's scope, and BGOW-001.01 which owns it is Done."

That BGOW-001.05 obstacle is resolved by BGOW-001.144: the regenerated `synthetic-run-transport-v1` schema now requires `coredns_image_manifest_sha256`, so the CoreDNS artifact digest is a closed, pattern-constrained member of this lock and a lock whose CoreDNS digest is absent or malformed is refused. No schema omission remains.

## Release run-context activation obstacle

BGOW-001.50 cannot commit an accepted release run-context owner lock from this
offline tree. The accepted key-provider and transport locks are committed, but
a live run is required to obtain the bootstrap compact JWS, the
sequence-zero trust projection, and the accepted transport TLS root DER of that
run. The external handoff authority has no local DNS or route, the durable
scheduler is external, and the three institutional reviewer private keys must
remain with their external keyholders.

`ActivationCoordinator` now derives these conditions by inspecting the two
fixed repository lock paths, the fixed external-input artefact/proof paths and
the resolved reachable external handoff/scheduler endpoints before nonce
consumption, activation or writing. It therefore rejects absence by name as
`KEY_PROVIDER_LOCK_MISSING`, `TRANSPORT_LOCK_MISSING`,
`BOOTSTRAP_MATERIAL_MISSING`, `EXTERNAL_HANDOFF_STORE_MISSING`,
`DURABLE_SCHEDULER_MISSING`, and `EXTERNAL_KEYHOLDERS_MISSING`. It never
substitutes zero or placeholder digests. The raw-byte writer entry point has
been removed: only inspected and cryptographically qualified material can reach
the internal writer. It is exercised with real generated inputs only in a
temporary root and no accepted run-context lock instance is stored here.
