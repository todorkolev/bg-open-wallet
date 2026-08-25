# APP-IOS implementation boundary

`Package.swift` is the Linux-portable Swift 6 domain and byte-contract lane.
It has no external Swift dependencies and is built and tested by the sealed,
network-none foundation gate.

`BGOpenWalletApp/` and `BGOpenWallet.xcodeproj/` are the bilingual accessible
SwiftUI, Secure Enclave and anchors-only `SecTrust` facades. They are not
claimed as executed here: BGOW-001.49 owns Xcode/codesign/simulator/physical
device qualification, BGOW-001.54 owns OS trust installation and associated
domain evidence, and BGOW-001.44 owns the diagnostics-SDK absence matrix.

The `.test` manifest is accepted only as manager policy and has no self-update
API. Link-bearing archive entries were removed from the simulator format rather
than followed or guarded during extraction; only normalized directories and
regular files are constructible.

`Activation.swift`, `PIDFlows.swift`, `ProofOfAge.swift` and `FlowSafety.swift`
implement the portable `CTR-001`/`002`/`010`/`025`/`026` client state machines.
Activation and route inputs are closed allowlists, removing activation-time
credential WIA/KA and active SVC-WUS/generic-attestation extension points by
construction. PoA failure guards terminalize the epoch and overwrite the same
reference-backed 30-key buffers before dropping them; tests retain witnesses to
those byte cells so either removing terminalization or removing the overwrite
fails independently. The implementation does not claim Xcode, codesign,
simulator, physical Secure Enclave, OS associated-domain, or runtime diagnostics
evidence; BGOW-001.49, BGOW-001.54 and BGOW-001.44 own those respective gates.
