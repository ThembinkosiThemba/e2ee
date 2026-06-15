package crypto

import (
	"crypto/sha256"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// DoubleRatchet combines a DH ratchet with the symmetric KDF chain from Phase 2.
//
// Every message carries the sender's current DH public key. When the receiver
// sees a key they haven't seen before, they perform a DH ratchet step:
//  1. ECDH(old_dhs, new_dhr)  → feeds root chain → new receiving chain
//  2. Generate fresh dhs
//  3. ECDH(new_dhs, new_dhr)  → feeds root chain → new sending chain
//
// This "heals" the session: an attacker who stole the old chain key can no
// longer compute future keys because they don't have the new DH private key.
type DoubleRatchet struct {
	mu sync.Mutex

	dhs    KeyPair  // our current DH ratchet keypair (rotated on every ratchet step)
	dhr    [32]byte // their latest DH ratchet public key (from message headers)
	hasDHr bool

	rk  []byte // root key — updated on every DH ratchet step
	cks *Chain // sending chain (nil until first DH ratchet step for responder)
	ckr *Chain // receiving chain (nil until first message arrives)
}

// InitInitiator sets up the Double Ratchet for the side that opened the session.
//
// sk      — shared secret from the ECDH handshake
// peerPub — peer's ephemeral public key from the handshake (their initial DH ratchet key)
//
// The initiator can send immediately: the first DH step derives CKs right here.
func InitInitiator(sk []byte, peerPub [32]byte) (*DoubleRatchet, error) {
	dhs, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	dhOut, err := ECDH(dhs.Private, peerPub)
	if err != nil {
		return nil, err
	}
	newRK, cks := kdfRK(sk, dhOut)
	return &DoubleRatchet{
		dhs:    *dhs,
		dhr:    peerPub,
		hasDHr: true,
		rk:     newRK,
		cks:    NewChain(cks),
	}, nil
}

// InitResponder sets up the Double Ratchet for the side that accepted the session.
//
// sk          — shared secret from the ECDH handshake
// ownKeypair  — the ephemeral keypair the responder used in the handshake;
//
//	this becomes their initial DH ratchet keypair.
//
// The responder must receive at least one message before they can send — the
// incoming DH key triggers the first ratchet step that creates their send chain.
func InitResponder(sk []byte, ownKeypair KeyPair) *DoubleRatchet {
	return &DoubleRatchet{
		dhs: ownKeypair,
		rk:  append([]byte{}, sk...),
	}
}

// Encrypt advances the sending chain and returns:
//
//	dhPub      — our current DH ratchet public key (must be sent in the message header)
//	ciphertext — AES-256-GCM encrypted payload
func (dr *DoubleRatchet) Encrypt(plaintext []byte) ([32]byte, []byte, error) {
	dr.mu.Lock()
	defer dr.mu.Unlock()

	if dr.cks == nil {
		return [32]byte{}, nil, fmt.Errorf("no sending chain yet — receive a message first")
	}
	msgKey := dr.cks.Advance()
	ct, err := Encrypt(msgKey, plaintext)
	return dr.dhs.Public, ct, err
}

// Decrypt performs a DH ratchet step if theirDHPub is new, then advances the
// receiving chain to decrypt the message.
func (dr *DoubleRatchet) Decrypt(theirDHPub [32]byte, ciphertext []byte) ([]byte, error) {
	dr.mu.Lock()
	defer dr.mu.Unlock()

	if !dr.hasDHr || theirDHPub != dr.dhr {
		dr.dhr = theirDHPub
		dr.hasDHr = true

		// Step 1: derive receiving chain using the OLD dhs + NEW dhr.
		dhOut, err := ECDH(dr.dhs.Private, dr.dhr)
		if err != nil {
			return nil, err
		}
		rk1, ckr := kdfRK(dr.rk, dhOut)
		dr.ckr = NewChain(ckr)

		// Step 2: rotate to a fresh DH keypair so replies use a new key.
		newDHs, err := GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		dr.dhs = *newDHs

		// Step 3: derive sending chain using the NEW dhs + same dhr.
		dhOut, err = ECDH(dr.dhs.Private, dr.dhr)
		if err != nil {
			return nil, err
		}
		rk2, cks := kdfRK(rk1, dhOut)
		dr.rk = rk2
		dr.cks = NewChain(cks)
	}

	if dr.ckr == nil {
		return nil, fmt.Errorf("receiving chain not initialised")
	}
	msgKey := dr.ckr.Advance()
	return Decrypt(msgKey, ciphertext)
}

// kdfRK feeds a DH output into the root chain, returning a new root key and
// a fresh chain key. Uses HKDF-SHA256 with the current root key as salt.
func kdfRK(rk, dhOut []byte) (newRK, chainKey []byte) {
	r := hkdf.New(sha256.New, dhOut, rk, []byte("e2ee-ratchet-v1"))
	newRK = make([]byte, 32)
	chainKey = make([]byte, 32)
	io.ReadFull(r, newRK)
	io.ReadFull(r, chainKey)
	return
}
