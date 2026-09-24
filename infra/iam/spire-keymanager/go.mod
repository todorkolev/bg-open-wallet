module bg.openwallet/infra/iam/spire-keymanager

go 1.26.0

// The SPIRE server KeyManager plugin BGOW-001.152 implements talks to the
// OPS-KEYS broker over SPIFFE mTLS, so go-spiffe is the registration's own
// dependency closure. Canon selects go-spiffe at
// docs/architecture/implementation-technology-stack.md:1445 without pinning a
// version; v2.8.2 is this implementation's version choice. This module is an
// empty registration: the plugin itself remains BGOW-001.152.
require github.com/spiffe/go-spiffe/v2 v2.8.2
