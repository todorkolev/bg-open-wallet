package witness

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

func LeafHash(leaf []byte) [32]byte {
	return sha256.Sum256(append([]byte{0}, leaf...))
}

func NodeHash(left, right [32]byte) [32]byte {
	b := make([]byte, 1, 65)
	b[0] = 1
	b = append(b, left[:]...)
	b = append(b, right[:]...)
	return sha256.Sum256(b)
}

func VerifyInclusion(leaf []byte, index, size uint64, proof [][32]byte, root [32]byte) error {
	if size == 0 || index >= size {
		return errors.New("invalid inclusion position")
	}
	fn, sn := index, size-1
	r := LeafHash(leaf)
	for _, p := range proof {
		if sn == 0 {
			return errors.New("oversized inclusion proof")
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(r[:], root[:]) {
		return errors.New("inclusion proof does not reach checkpoint root")
	}
	return nil
}

// VerifyConsistency implements the RFC 6962 append-only proof algorithm.
func VerifyConsistency(oldSize, newSize uint64, oldRoot, newRoot [32]byte, proof [][32]byte) error {
	if oldSize == 0 || oldSize > newSize {
		return errors.New("invalid consistency sizes")
	}
	if oldSize == newSize {
		if len(proof) != 0 || !bytes.Equal(oldRoot[:], newRoot[:]) {
			return errors.New("same-size checkpoints disagree")
		}
		return nil
	}
	fn, sn := oldSize-1, newSize-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	var fr, sr [32]byte
	i := 0
	if fn == 0 {
		fr, sr = oldRoot, oldRoot
	} else {
		if len(proof) == 0 {
			return errors.New("missing consistency proof")
		}
		fr, sr = proof[0], proof[0]
		i = 1
	}
	for ; i < len(proof); i++ {
		p := proof[i]
		if sn == 0 {
			return errors.New("oversized consistency proof")
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(p, fr)
			sr = NodeHash(p, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(fr[:], oldRoot[:]) || !bytes.Equal(sr[:], newRoot[:]) {
		return errors.New("invalid consistency proof")
	}
	return nil
}
