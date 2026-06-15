package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Chain is a one-directional symmetric ratchet.
// Each Advance call yields a unique per-message key and steps the chain forward.
// The key is destroyed after use — it cannot be reconstructed from later state.
type Chain struct {
	key [32]byte
}

func NewChain(key []byte) *Chain {
	c := &Chain{}
	copy(c.key[:], key)
	return c
}

// Advance derives the next message key and moves the chain forward.
//
//	message key  = HMAC-SHA256(chainKey, 0x01)
//	next chain   = HMAC-SHA256(chainKey, 0x02)
func (c *Chain) Advance() []byte {
	msgKey := chainHMAC(c.key[:], 0x01)
	next := chainHMAC(c.key[:], 0x02)
	copy(c.key[:], next)
	return msgKey
}

func chainHMAC(key []byte, label byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte{label})
	return h.Sum(nil)
}

// DeriveChainKeys splits a session key into two independent 32-byte chain keys.
// The initiator uses (k1 → send, k2 → recv); the responder swaps them.
// This ensures alice's send chain == bob's receive chain, and vice versa.
func DeriveChainKeys(sessionKey []byte) (k1, k2 []byte, err error) {
	r := hkdf.New(sha256.New, sessionKey, nil, []byte("e2ee-chains-v1"))
	k1 = make([]byte, 32)
	k2 = make([]byte, 32)
	if _, err = io.ReadFull(r, k1); err != nil {
		return
	}
	_, err = io.ReadFull(r, k2)
	return
}
