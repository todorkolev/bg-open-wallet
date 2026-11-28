package witness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	transparency "bg.openwallet/services/transparency-service"
)

func testTrustPins(t *testing.T, input VerifyInput) map[string]string {
	t.Helper()
	var capsule trustCapsule
	if err := json.Unmarshal(input.CapsuleBytes, &capsule); err != nil {
		t.Fatal(err)
	}
	return map[string]string{capsule.RunID: input.ExpectedBootstrapSPKI}
}

func publicationWire(input VerifyInput) transparency.PublishHTTPRequest {
	encode := base64.RawURLEncoding.EncodeToString
	history := make(map[string]string, len(input.ProjectionHistory))
	for key, projection := range input.ProjectionHistory {
		history[key] = string(projection)
	}
	path := make([]string, len(input.ConsistencyPath))
	for i, hash := range input.ConsistencyPath {
		path[i] = hex.EncodeToString(hash[:])
	}
	return transparency.PublishHTTPRequest{
		ManifestBase64URL: encode(input.ManifestBytes), BundleBase64URL: encode(input.BundleBytes),
		CapsuleBase64URL: encode(input.CapsuleBytes), ExpectedBootstrapSPKI: input.ExpectedBootstrapSPKI,
		ProjectionHistory: history, ConsistencyPath: path,
	}
}

func postWire(t *testing.T, client *http.Client, endpoint string, wire any) (int, []byte, error) {
	t.Helper()
	body := mustJCS(t, wire)
	response, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	return response.StatusCode, encoded, err
}

func TestArchiveRecoveryDiscardsInterruptedHistoryWrite(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{sequence: 1, witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	genesis := fixture.predecessorInputs[0]
	successor := fixture.input
	root := t.TempDir()
	archive, err := OpenArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	pins := testTrustPins(t, genesis)
	now := func() time.Time { return successor.DurableAt }
	first, err := NewRuntimeVerifier(archive, now, pins).VerifyAndArchive(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	staged := archive.historyPath(first.Head.Origin, first.Head.Size+1) + ".new-1700000000000000000"
	if err := os.WriteFile(staged, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive, err = OpenArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	heads, err := archive.Recover(first.Head.Origin)
	if err != nil || len(heads) != 1 || heads[0] != first.Head {
		t.Fatalf("unexpected recovered history: heads=%v err=%v", heads, err)
	}
	if _, err := os.Stat(staged); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned staging file remains: %v", err)
	}
	if _, err := NewRuntimeVerifier(archive, now, pins).VerifyAndArchive(successor); err != nil {
		t.Fatalf("verification after archive recovery: %v", err)
	}
	heads, err = archive.Recover(first.Head.Origin)
	if err != nil || len(heads) != 2 {
		t.Fatalf("successor missing from recovered history: heads=%v err=%v", heads, err)
	}
}

func TestProductionRuntimeWiresVerifyAndDurableArchive(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{sequence: 2, witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	genesis, pending := fixture.predecessorInputs[0], fixture.predecessorInputs[1]
	successor := fixture.input
	var capsule trustCapsule
	if err := json.Unmarshal(genesis.CapsuleBytes, &capsule); err != nil {
		t.Fatal(err)
	}

	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	var durableAt atomic.Value
	durableAt.Store(genesis.DurableAt)
	now := func() time.Time { return durableAt.Load().(time.Time) }
	runtime := NewRuntimeVerifier(archive, now, testTrustPins(t, genesis))
	var witnessCalls atomic.Int32
	var loseWitnessResponse atomic.Bool
	witnessHandler := NewRuntimeHandler(runtime)
	witnessServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		witnessCalls.Add(1)
		if loseWitnessResponse.Swap(false) {
			dropCommittedResponse(w, r, witnessHandler)
			return
		}
		witnessHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(witnessServer.Close)
	client, err := transparency.NewWitnessClient(witnessServer.URL, witnessServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	publisherRoot := t.TempDir()
	publisher, err := transparency.OpenPublisher(publisherRoot, client, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = publisher.Close() })
	var activePublisher atomic.Pointer[transparency.Publisher]
	activePublisher.Store(publisher)
	var losePublisherResponse atomic.Bool
	publisherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := transparency.NewRuntimeHandler(activePublisher.Load())
		if losePublisherResponse.Swap(false) {
			dropCommittedResponse(w, r, handler)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(publisherServer.Close)

	genesisWire, pendingWire, successorWire := publicationWire(genesis), publicationWire(pending), publicationWire(successor)
	post := func(t *testing.T, wire transparency.PublishHTTPRequest, wantStatus int) []byte {
		t.Helper()
		status, body, err := postWire(t, publisherServer.Client(), publisherServer.URL+"/release", wire)
		if err != nil || status != wantStatus {
			t.Fatalf("publish status=%d want=%d body=%q err=%v", status, wantStatus, body, err)
		}
		return body
	}
	requireHead := func(t *testing.T, body []byte, wantDigest string) {
		t.Helper()
		var head transparency.Head
		if err := json.Unmarshal(body, &head); err != nil || head.ManifestDigest != wantDigest {
			t.Fatalf("wrong committed head: %+v err=%v", head, err)
		}
	}
	rejected := genesisWire
	var envelope bundle
	if err := json.Unmarshal(genesis.BundleBytes, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.WitnessBindings = nil
	rejected.BundleBase64URL = base64.RawURLEncoding.EncodeToString(mustJCS(t, envelope))
	genesisDigest, pendingDigest, successorDigest := digest(genesis.ManifestBytes), digest(pending.ManifestBytes), digest(successor.ManifestBytes)

	t.Run("rejected bundle leaves the digest paths free for a verified correction", func(t *testing.T) {
		post(t, rejected, http.StatusBadRequest)
		if _, err := publisher.Bundle(genesisDigest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected bundle occupied its path: %v", err)
		}
		if _, err := publisher.Manifest(genesisDigest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected manifest occupied its path: %v", err)
		}
		// Exercise upgrade from a former writer that staged directly at the digest path.
		legacyPath := filepath.Join(publisherRoot, "transparency", "by-manifest-sha256", genesisDigest+".json")
		if err := os.WriteFile(legacyPath, mustJCS(t, envelope), 0o600); err != nil {
			t.Fatal(err)
		}
		requireHead(t, post(t, genesisWire, http.StatusOK), genesisDigest)
	})

	t.Run("a lost witness response leaves a retryable publisher", func(t *testing.T) {
		durableAt.Store(pending.DurableAt)
		loseWitnessResponse.Store(true)
		post(t, pendingWire, http.StatusBadGateway)
		if _, err := publisher.Bundle(pendingDigest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unconfirmed bundle occupied its path: %v", err)
		}
		heads, err := archive.Recover("bg-open-wallet.test/release-transparency/" + capsule.RunID)
		if err != nil || len(heads) != 2 {
			t.Fatalf("witness failed to archive before dropping the reply: heads=%v err=%v", heads, err)
		}
	})

	t.Run("restart reconciles the lost witness reply beyond the deadline before its successor", func(t *testing.T) {
		if err := publisher.Close(); err != nil {
			t.Fatal(err)
		}
		durableAt.Store(pending.DurableAt.Add(16 * time.Minute))
		publisher, err = transparency.OpenPublisher(publisherRoot, client, now)
		if err != nil {
			t.Fatal(err)
		}
		activePublisher.Store(publisher)

		before := witnessCalls.Load()
		losePublisherResponse.Store(true)
		status, _, err := postWire(t, publisherServer.Client(), publisherServer.URL+"/release", successorWire)
		if err == nil || status != 0 {
			t.Fatalf("expected the successor publication reply to be lost: status=%d err=%v", status, err)
		}
		if witnessCalls.Load() != before+2 {
			t.Fatal("publisher did not reconcile its prepared release before verifying the successor")
		}
		if got, err := publisher.Bundle(pendingDigest); err != nil || !bytes.Equal(got, pending.BundleBytes) {
			t.Fatalf("recovery did not commit the exact prepared bundle: %v", err)
		}

		requireHead(t, post(t, successorWire, http.StatusOK), successorDigest)
		requireHead(t, post(t, pendingWire, http.StatusOK), pendingDigest)
		if witnessCalls.Load() != before+2 {
			t.Fatal("committed retry contacted the witness")
		}
	})

	t.Run("conflicting bytes cannot replace a committed release", func(t *testing.T) {
		post(t, rejected, http.StatusConflict)
		differentCapsule := genesisWire
		differentCapsule.CapsuleBase64URL = base64.RawURLEncoding.EncodeToString([]byte("{}"))
		post(t, differentCapsule, http.StatusConflict)
		differentPin := genesisWire
		differentPin.ExpectedBootstrapSPKI = strings.Repeat("f", 64)
		post(t, differentPin, http.StatusBadRequest)
		chain, err := publisher.Recover()
		if err != nil || len(chain) != 3 || chain[0].ManifestDigest != genesisDigest || chain[1].ManifestDigest != pendingDigest || chain[2].ManifestDigest != successorDigest {
			t.Fatalf("conflict changed committed chain: chain=%v err=%v", chain, err)
		}
		if got, err := publisher.Bundle(genesisDigest); err != nil || !bytes.Equal(got, genesis.BundleBytes) {
			t.Fatalf("conflict changed committed bundle: err=%v", err)
		}
	})
}

func dropCommittedResponse(w http.ResponseWriter, req *http.Request, handler http.Handler) {
	record := httptest.NewRecorder()
	handler.ServeHTTP(record, req)
	if record.Code != http.StatusOK {
		w.WriteHeader(record.Code)
		return
	}
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = conn.Close()
}

func TestRuntimeRequiresIndependentlyConfiguredRunPin(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	request := publicationWire(fixture.input)
	wire := VerifyHTTPRequest{ManifestBase64URL: request.ManifestBase64URL, BundleBase64URL: request.BundleBase64URL,
		CapsuleBase64URL: request.CapsuleBase64URL, ExpectedBootstrapSPKI: request.ExpectedBootstrapSPKI,
		DurableAt: fixture.input.DurableAt.UTC().Format("2006-01-02T15:04:05Z")}
	now := func() time.Time { return fixture.input.DurableAt }
	pins := testTrustPins(t, fixture.input)
	differentRun := base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210"))
	wrongPin := strings.Repeat("f", 64)
	for _, tc := range []struct {
		name      string
		pins      map[string]string
		assertion string
		status    int
	}{
		{"unconfigured", nil, wire.ExpectedBootstrapSPKI, http.StatusServiceUnavailable},
		{"unregistered run", map[string]string{differentRun: wire.ExpectedBootstrapSPKI}, wire.ExpectedBootstrapSPKI, http.StatusBadRequest},
		{"payload pin disagrees with independent pin", pins, wrongPin, http.StatusBadRequest},
		{"wire and capsule agree on an untrusted pin", testTrustPins(t, VerifyInput{CapsuleBytes: fixture.input.CapsuleBytes, ExpectedBootstrapSPKI: wrongPin}), wire.ExpectedBootstrapSPKI, http.StatusBadRequest},
		{"configured run and assertion match", pins, wire.ExpectedBootstrapSPKI, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewRuntimeHandler(NewRuntimeVerifier(archive, now, tc.pins))
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				probe := httptest.NewRequest(method, "/verify-and-archive", nil)
				probe.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, probe)
				if response.Code != http.StatusBadRequest || strings.TrimSpace(response.Body.String()) != "request rejected" {
					t.Fatalf("invalid %s probe: %d %q", method, response.Code, response.Body.String())
				}
			}
			wire.ExpectedBootstrapSPKI = tc.assertion
			req := httptest.NewRequest(http.MethodPost, "/verify-and-archive", bytes.NewReader(mustJCS(t, wire)))
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.status {
				t.Fatalf("HTTP %d want %d: %s", res.Code, tc.status, res.Body)
			}
		})
	}
}

func TestRuntimeCanDecodeMaximumBundleAndClassifiesArchiveFailure(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	now := func() time.Time { return fixture.input.DurableAt }
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	request := publicationWire(fixture.input)
	wire := VerifyHTTPRequest{ManifestBase64URL: request.ManifestBase64URL, BundleBase64URL: request.BundleBase64URL,
		CapsuleBase64URL: request.CapsuleBase64URL, ExpectedBootstrapSPKI: request.ExpectedBootstrapSPKI,
		DurableAt: now().UTC().Format("2006-01-02T15:04:05Z")}
	post := func(runtime *RuntimeVerifier, wire VerifyHTTPRequest) int {
		req := httptest.NewRequest(http.MethodPost, "/verify-and-archive", bytes.NewReader(mustJCS(t, wire)))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		NewRuntimeHandler(runtime).ServeHTTP(res, req)
		return res.Code
	}
	large := wire
	large.BundleBase64URL = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'a'}, MaximumBundleBytes))
	if got := post(NewRuntimeVerifier(archive, now, nil), large); got != http.StatusServiceUnavailable {
		t.Fatalf("maximum-sized wire bundle did not reach the trust lookup: HTTP %d", got)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if got := post(NewRuntimeVerifier(archive, now, testTrustPins(t, fixture.input)), wire); got != http.StatusInternalServerError {
		t.Fatalf("closed local archive: got HTTP %d", got)
	}
}

func TestParseTrustPins(t *testing.T) {
	run := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	pin := strings.Repeat("a", 64)
	encoded := string(mustJCS(t, map[string]string{run: pin}))
	pins, err := ParseTrustPins(encoded)
	if err != nil || pins[run] != pin {
		t.Fatalf("valid configured run pin rejected: %v", err)
	}
	duplicate := "{" + encoded[1:len(encoded)-1] + "," + encoded[1:]
	for _, invalid := range []string{"null", "[]", duplicate, encoded + "{}", string(mustJCS(t, map[string]string{run: "invalid"}))} {
		if _, err := ParseTrustPins(invalid); err == nil {
			t.Fatal("invalid pin configuration admitted")
		}
	}
}

func TestWritableRootsExcludeOtherProcesses(t *testing.T) {
	publisherOpen := func(root string) (io.Closer, error) {
		client, err := transparency.NewWitnessClient("http://localhost", http.DefaultClient)
		if err != nil {
			return nil, err
		}
		return transparency.OpenPublisher(root, client, time.Now)
	}
	archiveOpen := func(root string) (io.Closer, error) { return OpenArchive(root) }
	stores := map[string]func(string) (io.Closer, error){"publisher": publisherOpen, "archive": archiveOpen}
	if root := os.Getenv("BGOW_TEST_CONTENDED_ROOT"); root != "" {
		open := stores[os.Getenv("BGOW_TEST_CONTENDED_STORE")]
		store, err := open(root)
		if err == nil {
			_ = store.Close()
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("second process: expected EWOULDBLOCK, got %v", err)
		}
		return
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			first, err := open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			other, err := open(root)
			if err == nil {
				_ = other.Close()
			}
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				t.Fatalf("second store: expected EWOULDBLOCK, got %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWritableRootsExcludeOtherProcesses$")
			cmd.Env = append(os.Environ(), "BGOW_TEST_CONTENDED_ROOT="+root, "BGOW_TEST_CONTENDED_STORE="+name)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("cross-process lock check: %v\n%s", err, output)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := open(root)
			if err != nil {
				t.Fatalf("could not reopen after lock release: %v", err)
			}
			_ = reopened.Close()
		})
	}
}

func TestArchiveRecoversCheckpointJournalAndRefusesUnjournaledFork(t *testing.T) {
	root := t.TempDir()
	archive, err := OpenArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })

	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: time.Minute, durableOffset: 2 * time.Minute})
	at := fixture.input.DurableAt
	runtime := NewRuntimeVerifier(archive, func() time.Time { return at }, testTrustPins(t, fixture.input))
	operational := filepath.Join(root, "journal", "operational")
	if err := os.Remove(operational); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(operational, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.VerifyAndArchive(fixture.input); !errors.Is(err, errArchiveUnavailable) {
		t.Fatalf("expected journal write failure after checkpoint commit, got %v", err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(operational); err != nil {
		t.Fatal(err)
	}
	archive, err = OpenArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	retryTime := at.Add(time.Hour)
	runtime = NewRuntimeVerifier(archive, func() time.Time { return retryTime }, testTrustPins(t, fixture.input))
	maintenance := make(chan error, 1)
	go func() { maintenance <- archive.PurgeJournals(retryTime) }()
	verified, err := runtime.VerifyAndArchive(fixture.input)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-maintenance; err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(operational)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one recovered operational entry, got %v, %v", entries, err)
	}
	value, err := os.ReadFile(filepath.Join(operational, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var journal journalRecord
	if err := decodeExactJCS(value, &journal); err != nil || journal.CreatedAt != at.Format(time.RFC3339) {
		t.Fatalf("journal failed to retain checkpoint observation time: %+v %v", journal, err)
	}

	security := filepath.Join(root, "journal", "security")
	if err := os.Remove(security); err != nil {
		t.Fatal(err)
	}
	fork := verified.Head
	fork.Root[0] ^= 1
	err = archive.Observe(Observation{
		Head: fork, ManifestDigest: verified.ManifestDigest,
		NoteDigest: digest([]byte("fork")), Accepted: verified.Accepted,
	}, retryTime)
	if !errors.Is(err, errObservationConflict) || !errors.Is(err, errArchiveUnavailable) {
		t.Fatalf("fork should be refused with security journal error: %v", err)
	}
	heads, err := archive.Recover(verified.Head.Origin)
	if err != nil || len(heads) != 1 || heads[0] != verified.Head {
		t.Fatalf("refused fork changed archived history: %v %v", heads, err)
	}
}

func TestRuntimeDistinguishesInvalidConsistencyProofFromAuthenticatedFork(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{sequence: 1, forkGenesis: true, witnessOffset: time.Minute, durableOffset: 2 * time.Minute})
	genesis, successor := fixture.predecessorInputs[0], fixture.input
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	observedAt := successor.DurableAt.Add(time.Minute)
	runtime := NewRuntimeVerifier(archive, func() time.Time { return observedAt }, testTrustPins(t, genesis))
	post := func(input VerifyInput) *httptest.ResponseRecorder {
		wire := publicationWire(input)
		request := httptest.NewRequest(http.MethodPost, "/verify-and-archive", bytes.NewReader(mustJCS(t, VerifyHTTPRequest{
			ManifestBase64URL: wire.ManifestBase64URL, BundleBase64URL: wire.BundleBase64URL,
			CapsuleBase64URL: wire.CapsuleBase64URL, ExpectedBootstrapSPKI: wire.ExpectedBootstrapSPKI,
			ProjectionHistory: wire.ProjectionHistory, ConsistencyPath: wire.ConsistencyPath,
			DurableAt: input.DurableAt.Format(time.RFC3339),
		})))
		request.Header.Set("Content-Type", "application/json")
		result := httptest.NewRecorder()
		NewRuntimeHandler(runtime).ServeHTTP(result, request)
		return result
	}
	if result := post(genesis); result.Code != http.StatusOK {
		t.Fatalf("genesis: got HTTP %d %q", result.Code, result.Body.String())
	}
	verified, err := Verify(genesis)
	if err != nil {
		t.Fatal(err)
	}
	security := filepath.Join(archive.root, "journal", "security")
	missing := successor
	missing.ConsistencyPath = nil
	if result := post(missing); result.Code != http.StatusBadRequest || result.Body.String() != "CONSISTENCY_PROOF_INVALID\n" {
		t.Fatalf("missing proof: got HTTP %d %q", result.Code, result.Body.String())
	}
	if entries, err := os.ReadDir(security); err != nil || len(entries) != 0 {
		t.Fatalf("missing proof produced a security finding: %v, %v", entries, err)
	}

	fork := fixture.genesisFork
	forked, err := Verify(fork)
	if err != nil {
		t.Fatalf("fork must verify independently with the same run pin: %v", err)
	}
	if fork.ExpectedBootstrapSPKI != genesis.ExpectedBootstrapSPKI || forked.Head.Origin != verified.Head.Origin ||
		forked.Head.Size != verified.Head.Size || forked.Head.Root == verified.Head.Root {
		t.Fatalf("fixture does not contain conflicting signed heads: %+v, %+v", verified.Head, forked.Head)
	}
	if result := post(fork); result.Code != http.StatusConflict {
		t.Fatalf("authenticated checkpoint fork: got HTTP %d %q", result.Code, result.Body.String())
	}
	entries, err := os.ReadDir(security)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected a durable finding at the time of refusal: %v, %v", entries, err)
	}
	encoded, err := os.ReadFile(filepath.Join(security, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	want := Finding{Class: "SPLIT_VIEW", Origin: verified.Head.Origin, TreeSize: verified.Head.Size,
		FirstRoot: hex.EncodeToString(verified.Head.Root[:]), SecondRoot: hex.EncodeToString(forked.Head.Root[:]),
		ObservedAt: observedAt.Format(time.RFC3339)}
	var finding Finding
	if err := decodeExactJCS(encoded, &finding); err != nil || finding != want {
		t.Fatalf("unexpected security finding: %+v, %v", finding, err)
	}
	if heads, err := archive.Recover(verified.Head.Origin); err != nil || len(heads) != 1 || heads[0] != verified.Head {
		t.Fatalf("refusals changed archived history: %v, %v", heads, err)
	}
	if result := post(successor); result.Code != http.StatusOK {
		t.Fatalf("successor with complete proof: got HTTP %d %q", result.Code, result.Body.String())
	}
	if result := post(fork); result.Code != http.StatusConflict {
		t.Fatalf("historical fork: got HTTP %d %q", result.Code, result.Body.String())
	}
	if err := os.RemoveAll(security); err != nil {
		t.Fatal(err)
	}
	if result := post(fork); result.Code != http.StatusInternalServerError {
		t.Fatalf("security journal unavailable: got HTTP %d %q", result.Code, result.Body.String())
	}
}

func TestArchiveJournalRecoveryChecksObservationTimeAndLegacyIntegrity(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: time.Minute, durableOffset: 2 * time.Minute})
	at := fixture.input.DurableAt
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	runtime := NewRuntimeVerifier(archive, func() time.Time { return at }, testTrustPins(t, fixture.input))
	verified, err := runtime.VerifyAndArchive(fixture.input)
	if err != nil {
		t.Fatal(err)
	}
	path := archive.historyPath(verified.Head.Origin, verified.Head.Size)
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(encoded, &record); err != nil {
		t.Fatal(err)
	}
	operational := filepath.Join(archive.root, "journal", "operational")
	if err := os.RemoveAll(operational); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(operational, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRecord := func() {
		t.Helper()
		if err := os.WriteFile(path, mustJCS(t, record), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, observedAt := range []string{at.Add(time.Hour).Format(time.RFC3339), ""} {
		if observedAt == "" {
			delete(record, "observed_at")
		} else {
			record["observed_at"] = observedAt
		}
		writeRecord()
		if err := archive.PurgeJournals(at); err == nil {
			t.Fatalf("removing or changing observed_at bypassed validation: %q", observedAt)
		}
		if _, err := archive.Recover(verified.Head.Origin); err == nil {
			t.Fatalf("tampered archive record was accepted: %q", observedAt)
		}
	}
	delete(record, "integrity_digest")
	record["integrity_digest"] = digest(mustJCS(t, record))
	for _, dated := range []bool{false, true} {
		if dated {
			record["observed_at"] = at.Format(time.RFC3339)
		}
		writeRecord()
		if err := archive.PurgeJournals(at); err != nil {
			t.Fatalf("legacy record failed recovery: %v", err)
		}
		if entries, err := os.ReadDir(operational); err != nil || len(entries) != 0 {
			t.Fatalf("legacy record produced an operational journal entry: %v, %v", entries, err)
		}
		if _, err := archive.Recover(verified.Head.Origin); err != nil {
			t.Fatalf("legacy head failed archive recovery: %v", err)
		}
	}
	delete(record, "observed_at")
	record["note_digest"] = digest([]byte("tampered legacy note"))
	writeRecord()
	if err := archive.PurgeJournals(at); err == nil {
		t.Fatal("invalid legacy digest bypassed journal recovery validation")
	}
}
