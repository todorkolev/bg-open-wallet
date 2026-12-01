package witness

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

type Observation struct {
	Head            TreeHead
	ManifestDigest  string
	NoteDigest      string
	Accepted        AcceptedRelease
	Previous        *TreeHead
	ConsistencyPath [][32]byte
}

type Finding struct {
	Class      string `json:"class"`
	Origin     string `json:"origin"`
	TreeSize   uint64 `json:"tree_size"`
	FirstRoot  string `json:"first_root"`
	SecondRoot string `json:"second_root"`
	ObservedAt string `json:"observed_at"`
}

const operationalJournalAge = 30 * 24 * time.Hour

type archiveRecord struct {
	ObservedAt      string          `json:"observed_at,omitempty"`
	Origin          string          `json:"origin"`
	TreeSize        uint64          `json:"tree_size"`
	RootHash        string          `json:"root_hash"`
	ManifestDigest  string          `json:"manifest_digest"`
	NoteDigest      string          `json:"note_digest"`
	Accepted        AcceptedRelease `json:"accepted_release"`
	IntegrityDigest string          `json:"integrity_digest"`
	PreviousSize    *uint64         `json:"previous_size,omitempty"`
	PreviousRoot    string          `json:"previous_root,omitempty"`
	ConsistencyPath []string        `json:"consistency_path"`
}

type journalRecord struct {
	Class     string `json:"class"`
	CreatedAt string `json:"created_at"`
	Detail    string `json:"detail"`
}

type Archive struct {
	root string
	mu   sync.Mutex
	lock *os.File
}

func OpenArchive(root string) (*Archive, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, errors.New("archive root must be absolute")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock witness archive root: %w", err)
	}
	for _, directory := range []string{"history", "journal/operational", "journal/security"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o700); err != nil {
			_ = lock.Close()
			return nil, err
		}
	}
	for _, directory := range []string{"journal", "."} {
		if err := syncDirectory(filepath.Join(root, directory)); err != nil {
			_ = lock.Close()
			return nil, err
		}
	}
	return &Archive{root: root, lock: lock}, nil
}

func (a *Archive) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return nil
	}
	err := a.lock.Close()
	a.lock = nil
	return err
}

var errObservationConflict = errors.New("conflicting checkpoint observation")

func (a *Archive) Observe(observation Observation, observedAt time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return os.ErrClosed
	}
	if observation.Head.Origin == "" || strings.ContainsAny(observation.Head.Origin, "\r\n") || observation.Head.Size == 0 || releasewire.RequireDigest(observation.ManifestDigest) != nil || releasewire.RequireDigest(observation.NoteDigest) != nil || validateAcceptedReleaseShape(observation.Accepted) != nil || observation.Accepted.ManifestDigest != observation.ManifestDigest {
		return errors.New("invalid non-identity observation")
	}
	recorded, err := a.checkArchivedHeadLocked(observation.Head, observedAt)
	if err != nil {
		return err
	}
	if observation.Previous != nil {
		if observation.Previous.Origin != observation.Head.Origin {
			return errors.New("origin changed across archive chain")
		}
		if err := VerifyConsistency(observation.Previous.Size, observation.Head.Size, observation.Previous.Root, observation.Head.Root, observation.ConsistencyPath); err != nil {
			return fmt.Errorf("%w: %w", errConsistencyProofInvalid, err)
		}
	}
	path := a.historyPath(observation.Head.Origin, observation.Head.Size)
	if recorded != nil {
		if recorded.ManifestDigest != observation.ManifestDigest || recorded.NoteDigest != observation.NoteDigest || recorded.Accepted != observation.Accepted {
			return fmt.Errorf("%w: same-size release observation differs from archived record", errObservationConflict)
		}
		if err := syncDirectory(filepath.Join(a.root, "history")); err != nil {
			return err
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
		return a.recoverCheckpointJournalLocked(*recorded, observedAt)
	}
	heads, records, err := a.recoverLocked(observation.Head.Origin)
	if err != nil {
		return fmt.Errorf("%w: %w", errArchiveUnavailable, err)
	}
	if len(records) == 0 {
		if observation.Previous != nil || observation.Accepted.Sequence != 0 {
			return fmt.Errorf("%w: genesis observation must have sequence 0 and no predecessor", errObservationConflict)
		}
	} else {
		latest := heads[len(heads)-1]
		latestRec := records[len(records)-1]
		if latestRec.ManifestDigest == observation.ManifestDigest {
			return fmt.Errorf("%w: manifest already archived at tree size %d", errObservationConflict, latest.Size)
		}
		if observation.Previous == nil || observation.Previous.Size != latest.Size || observation.Previous.Root != latest.Root || observation.Head.Size <= latest.Size || observation.Accepted.Sequence != latestRec.Accepted.Sequence+1 {
			return fmt.Errorf("%w: observation does not advance the archived tip", errObservationConflict)
		}
	}
	history := make([]AcceptedRelease, 0, len(records)+1)
	for _, existing := range records {
		history = append(history, existing.Accepted)
	}
	history = append(history, observation.Accepted)
	if _, err := validateAcceptedHistory(history, history[0].ApplicationID, history[0].SignerIdentity); err != nil {
		return fmt.Errorf("%w: %w", errObservationConflict, err)
	}
	record := archiveRecord{ObservedAt: observedAt.UTC().Format(time.RFC3339), Origin: observation.Head.Origin, TreeSize: observation.Head.Size, RootHash: hex.EncodeToString(observation.Head.Root[:]), ManifestDigest: observation.ManifestDigest, NoteDigest: observation.NoteDigest, Accepted: observation.Accepted, ConsistencyPath: encodeHashPath(observation.ConsistencyPath)}
	if observation.Previous != nil {
		size := observation.Previous.Size
		record.PreviousSize = &size
		record.PreviousRoot = hex.EncodeToString(observation.Previous.Root[:])
	}
	integrityDigest, err := archiveIntegrityDigest(record)
	if err != nil {
		return err
	}
	record.IntegrityDigest = integrityDigest
	encoded, err := releasewire.MarshalJCS(record)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(directory)); err != nil {
		return err
	}
	if err := writeImmutable(path, encoded); err != nil {
		return err
	}
	return a.recoverCheckpointJournalLocked(record, observedAt)
}

func (a *Archive) Gossip(peer TreeHead, observedAt time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return os.ErrClosed
	}
	path := a.historyPath(peer.Origin, peer.Size)
	encoded, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("peer checkpoint is not in immutable archive")
		}
		return err
	}
	var record archiveRecord
	if err := decodeExactJCS(encoded, &record); err != nil {
		return err
	}
	if validateArchiveIntegrity(&record) != nil || record.Origin != peer.Origin || record.TreeSize != peer.Size {
		return errors.New("archived checkpoint failed integrity validation")
	}
	peerRoot := hex.EncodeToString(peer.Root[:])
	if record.RootHash != peerRoot {
		finding := Finding{Class: "SPLIT_VIEW", Origin: peer.Origin, TreeSize: peer.Size, FirstRoot: record.RootHash, SecondRoot: peerRoot, ObservedAt: observedAt.UTC().Format("2006-01-02T15:04:05Z")}
		return a.refuseConflictLocked(finding, fmt.Errorf("%w: gossip exposed split view", errObservationConflict))
	}
	return a.writeJournalLocked("operational", observedAt, "gossip view matched archive")
}

func (a *Archive) Recover(origin string) ([]TreeHead, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return nil, os.ErrClosed
	}
	heads, _, err := a.recoverLocked(origin)
	return heads, err
}

func (a *Archive) recoverLocked(origin string) ([]TreeHead, []archiveRecord, error) {
	directory := filepath.Dir(a.historyPath(origin, 1))
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	type item struct {
		record archiveRecord
		head   TreeHead
	}
	items := make([]item, 0, len(entries))
	for _, entry := range entries {
		if target, ok := stagingTarget(entry); ok && isHistoryRecordName(target) {
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return nil, nil, err
			}
			continue
		}
		if !entry.Type().IsRegular() || !isHistoryRecordName(entry.Name()) {
			return nil, nil, errors.New("archive contains unexpected filesystem entry")
		}
		encoded, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			return nil, nil, err
		}
		var record archiveRecord
		if err := decodeExactJCS(encoded, &record); err != nil {
			return nil, nil, errors.New("archive record failed exact recovery validation")
		}
		if validateArchiveIntegrity(&record) != nil || record.Origin != origin || releasewire.RequireDigest(record.ManifestDigest) != nil || releasewire.RequireDigest(record.NoteDigest) != nil || releasewire.RequireDigest(record.RootHash) != nil || validateAcceptedReleaseShape(record.Accepted) != nil || record.Accepted.ManifestDigest != record.ManifestDigest {
			return nil, nil, errors.New("archive record failed exact recovery validation")
		}
		rootBytes, _ := hex.DecodeString(record.RootHash)
		var root [32]byte
		copy(root[:], rootBytes)
		items = append(items, item{record: record, head: TreeHead{Origin: origin, Size: record.TreeSize, Root: root}})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].head.Size < items[j].head.Size })
	if len(items) > 0 && items[0].record.PreviousSize != nil {
		return nil, nil, errors.New("genesis archive record cannot declare a predecessor")
	}
	for i := 1; i < len(items); i++ {
		current := items[i]
		previous := items[i-1]
		if current.record.PreviousSize == nil || *current.record.PreviousSize != previous.head.Size || current.record.PreviousRoot != hex.EncodeToString(previous.head.Root[:]) {
			return nil, nil, errors.New("archive recovery found a gap or wrong predecessor")
		}
		path, err := decodeHashPath(current.record.ConsistencyPath)
		if err != nil || VerifyConsistency(previous.head.Size, current.head.Size, previous.head.Root, current.head.Root, path) != nil {
			return nil, nil, errors.New("archive recovery found a fork or invalid consistency proof")
		}
	}
	if len(items) > 0 {
		history := make([]AcceptedRelease, len(items))
		for i := range items {
			history[i] = items[i].record.Accepted
		}
		if _, err := validateAcceptedHistory(history, history[0].ApplicationID, history[0].SignerIdentity); err != nil {
			return nil, nil, errors.New("archive recovery found invalid accepted release history")
		}
	}
	heads := make([]TreeHead, len(items))
	records := make([]archiveRecord, len(items))
	for i := range items {
		heads[i] = items[i].head
		records[i] = items[i].record
	}
	return heads, records, nil
}

// VerificationPredecessor returns the archived predecessor for an idempotent
// retry of manifestDigest (along with its archived tree size), or the latest
// archived head (with expectedTreeSize 0) for a new manifest.
func (a *Archive) VerificationPredecessor(origin, manifestDigest string) (*Predecessor, uint64, error) {
	if releasewire.RequireDigest(manifestDigest) != nil {
		return nil, 0, errors.New("manifest digest invalid")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return nil, 0, os.ErrClosed
	}
	heads, records, err := a.recoverLocked(origin)
	if err != nil || len(heads) == 0 {
		return nil, 0, err
	}
	latest := heads[len(heads)-1]
	record := records[len(records)-1]
	if record.ManifestDigest != manifestDigest {
		history := make([]AcceptedRelease, len(records))
		for i := range records {
			history[i] = records[i].Accepted
		}
		return &Predecessor{Head: latest, ManifestDigest: record.ManifestDigest, AcceptedHistory: history}, 0, nil
	}
	if record.PreviousSize == nil {
		return nil, latest.Size, nil
	}
	if len(records) < 2 {
		return nil, 0, errors.New("archived predecessor missing")
	}
	raw, err := hex.DecodeString(record.PreviousRoot)
	if err != nil || len(raw) != 32 {
		return nil, 0, errors.New("archived predecessor invalid")
	}
	var root [32]byte
	copy(root[:], raw)
	previousRecord := records[len(records)-2]
	if previousRecord.RootHash != record.PreviousRoot || releasewire.RequireDigest(previousRecord.ManifestDigest) != nil {
		return nil, 0, errors.New("archived predecessor manifest invalid")
	}
	history := make([]AcceptedRelease, len(records)-1)
	for i := range history {
		history[i] = records[i].Accepted
	}
	return &Predecessor{Head: TreeHead{Origin: origin, Size: *record.PreviousSize, Root: root}, ManifestDigest: previousRecord.ManifestDigest, AcceptedHistory: history}, latest.Size, nil
}

func (a *Archive) PurgeJournals(now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return os.ErrClosed
	}
	for _, policy := range []struct {
		class string
		age   time.Duration
	}{{"operational", operationalJournalAge}, {"security", 180 * 24 * time.Hour}} {
		directory := filepath.Join(a.root, "journal", policy.class)
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			if target, ok := stagingTarget(entry); ok && releasewire.RequireDigest(strings.TrimSuffix(target, ".json")) == nil {
				if err := os.Remove(path); err != nil {
					return err
				}
				continue
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var fields map[string]json.RawMessage
			if err := releasewire.DecodeJCS(encoded, &fields, releasewire.DecodeOptions{}); err != nil {
				return errors.New("journal recovery rejected malformed record")
			}
			timeField := "created_at"
			if policy.class == "security" {
				timeField = "observed_at"
			}
			var timestamp string
			if raw, ok := fields[timeField]; !ok || json.Unmarshal(raw, &timestamp) != nil {
				return errors.New("journal recovery rejected malformed timestamp")
			}
			created, err := parseTime(timestamp)
			if err != nil {
				return err
			}
			if !created.Add(policy.age).After(now) {
				if err := os.Remove(path); err != nil {
					return err
				}
			}
		}
		if err := syncDirectory(directory); err != nil {
			return err
		}
	}
	return a.recoverCheckpointJournalsLocked(now)
}

func (a *Archive) recoverCheckpointJournalsLocked(now time.Time) error {
	history := filepath.Join(a.root, "history")
	origins, err := os.ReadDir(history)
	if err != nil {
		return err
	}
	for _, origin := range origins {
		if !origin.IsDir() || releasewire.RequireDigest(origin.Name()) != nil {
			return errors.New("archive contains unexpected origin entry")
		}
		directory := filepath.Join(history, origin.Name())
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			if target, ok := stagingTarget(entry); ok && isHistoryRecordName(target) {
				if err := os.Remove(path); err != nil {
					return err
				}
				continue
			}
			if !entry.Type().IsRegular() || !isHistoryRecordName(entry.Name()) {
				return errors.New("archive contains unexpected filesystem entry")
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var record archiveRecord
			if err := decodeExactJCS(encoded, &record); err != nil {
				return err
			}
			if validateArchiveIntegrity(&record) != nil || a.historyPath(record.Origin, record.TreeSize) != path {
				return errors.New("archive record failed journal recovery validation")
			}
			if err := a.recoverCheckpointJournalLocked(record, now); err != nil {
				return err
			}
		}
		if err := syncDirectory(directory); err != nil {
			return err
		}
	}
	return syncDirectory(history)
}

func (a *Archive) recoverCheckpointJournalLocked(record archiveRecord, now time.Time) error {
	if record.ObservedAt == "" {
		return nil
	}
	at, err := parseTime(record.ObservedAt)
	if err != nil {
		return err
	}
	if !at.Add(operationalJournalAge).After(now) {
		return nil
	}
	return a.writeJournalRecordLocked(journalRecord{Class: "operational", CreatedAt: record.ObservedAt, Detail: "checkpoint archived"}, record.IntegrityDigest)
}

func (a *Archive) refuseConflictLocked(finding Finding, conflict error) error {
	if err := a.writeFindingLocked(finding); err != nil {
		return errors.Join(conflict, fmt.Errorf("%w: security journal: %w", errArchiveUnavailable, err))
	}
	return conflict
}

func (a *Archive) checkArchivedHead(head TreeHead, observedAt time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lock == nil {
		return fmt.Errorf("%w: %w", errArchiveUnavailable, os.ErrClosed)
	}
	_, err := a.checkArchivedHeadLocked(head, observedAt)
	return err
}

func (a *Archive) checkArchivedHeadLocked(head TreeHead, observedAt time.Time) (*archiveRecord, error) {
	encoded, err := os.ReadFile(a.historyPath(head.Origin, head.Size))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArchiveUnavailable, err)
	}
	var record archiveRecord
	if decodeExactJCS(encoded, &record) != nil || validateArchiveIntegrity(&record) != nil ||
		record.Origin != head.Origin || record.TreeSize != head.Size {
		return nil, fmt.Errorf("%w: invalid archived checkpoint", errArchiveUnavailable)
	}
	root := hex.EncodeToString(head.Root[:])
	if record.RootHash != root {
		finding := Finding{Class: "SPLIT_VIEW", Origin: head.Origin, TreeSize: head.Size,
			FirstRoot: record.RootHash, SecondRoot: root, ObservedAt: observedAt.UTC().Format(time.RFC3339)}
		return nil, a.refuseConflictLocked(finding, fmt.Errorf("%w: same-size checkpoint fork detected", errObservationConflict))
	}
	return &record, nil
}

func (a *Archive) historyPath(origin string, size uint64) string {
	sum := digest([]byte(origin))
	return filepath.Join(a.root, "history", sum, fmt.Sprintf("%020d.json", size))
}

func (a *Archive) writeFindingLocked(finding Finding) error {
	if _, err := parseTime(finding.ObservedAt); err != nil {
		return err
	}
	encoded, err := releasewire.MarshalJCS(finding)
	if err != nil {
		return err
	}
	name := digest(encoded) + ".json"
	return writeImmutable(filepath.Join(a.root, "journal", "security", name), encoded)
}

func (a *Archive) writeJournalLocked(class string, at time.Time, detail string) error {
	record := journalRecord{Class: class, CreatedAt: at.UTC().Format(time.RFC3339), Detail: detail}
	return a.writeJournalRecordLocked(record, "")
}

func (a *Archive) writeJournalRecordLocked(record journalRecord, identity string) error {
	encoded, err := releasewire.MarshalJCS(record)
	if err != nil {
		return err
	}
	if identity == "" {
		identity = digest(encoded)
	}
	return writeImmutable(filepath.Join(a.root, "journal", record.Class, identity+".json"), encoded)
}

// Staging names use the target file name and a canonical Unix nanosecond suffix.
func stagingTarget(entry os.DirEntry) (string, bool) {
	target, suffix, found := strings.Cut(entry.Name(), ".new-")
	if !found || !entry.Type().IsRegular() || filepath.Ext(target) != ".json" {
		return "", false
	}
	stamp, err := strconv.ParseInt(suffix, 10, 64)
	return target, err == nil && strconv.FormatInt(stamp, 10) == suffix
}

func isHistoryRecordName(name string) bool {
	if len(name) != 25 || filepath.Ext(name) != ".json" {
		return false
	}
	size, err := strconv.ParseUint(name[:20], 10, 64)
	return err == nil && size > 0 && fmt.Sprintf("%020d.json", size) == name
}

func writeImmutable(path string, value []byte) error {
	if existing, err := os.ReadFile(path); err == nil {
		if bytes.Equal(existing, value) {
			return syncDirectory(filepath.Dir(path))
		}
		return errors.New("immutable archive object conflict")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := path + ".new-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(value); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	cleanup = false
	return syncDirectory(filepath.Dir(path))
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func encodeHashPath(path [][32]byte) []string {
	result := make([]string, len(path))
	for i := range path {
		result[i] = hex.EncodeToString(path[i][:])
	}
	return result
}

func archiveIntegrityDigest(record archiveRecord) (string, error) {
	projection := struct {
		archiveRecord
		// Omit the digest itself while retaining the legacy projection for undated records.
		IntegrityDigest string `json:"integrity_digest,omitempty"`
	}{archiveRecord: record}
	encoded, err := releasewire.MarshalJCS(projection)
	if err != nil {
		return "", err
	}
	return digest(encoded), nil
}

func validateArchiveIntegrity(record *archiveRecord) error {
	expected, err := archiveIntegrityDigest(*record)
	if err != nil || expected == record.IntegrityDigest {
		return err
	}
	if record.ObservedAt != "" {
		// Legacy records with an unbound timestamp can supply history, but cannot recreate a journal event.
		legacy := *record
		legacy.ObservedAt = ""
		if expected, err := archiveIntegrityDigest(legacy); err == nil && expected == record.IntegrityDigest {
			record.ObservedAt = ""
			return nil
		}
	}
	return errors.New("archive integrity digest mismatch")
}
