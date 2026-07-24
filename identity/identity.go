// Package identity implements pseudonymous agent identity, Bitcoin-style:
// an agent IS a keypair. There is no name, no KYC, no central registrar.
// Anyone can generate an identity for free — which is exactly why identity
// alone is NOT a Sybil defense. It's the anchor that other layers (stake,
// sponsorship, reputation) attach cost and accountability to.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

// AgentID is the public identity of an agent: the hex-encoded public key.
// This is the pseudonym — like a Bitcoin address, it reveals nothing about
// who controls it, but every action it takes is cryptographically
// attributable to whoever holds the private key.
type AgentID string

// Identity holds an agent's keypair. The private key never leaves the
// agent's own process/wallet in a real deployment; here it's modeled
// explicitly for clarity and testability.
type Identity struct {
	Public    ed25519.PublicKey
	private   ed25519.PrivateKey
	CreatedAt time.Time
}

// NewIdentity generates a fresh pseudonymous identity. This is intentionally
// as cheap as generating a Bitcoin keypair — free, offline, no permission
// needed. Sybil resistance does NOT come from making this expensive; it
// comes from later layers (see stake package).
func NewIdentity() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Public:    pub,
		private:   priv,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// ID returns the public, shareable AgentID for this identity.
func (i *Identity) ID() AgentID {
	return AgentID(hex.EncodeToString(i.Public))
}

// Sign produces a signature over an arbitrary message (e.g. a transaction
// receipt, a reputation attestation, a stake commitment).
func (i *Identity) Sign(message []byte) []byte {
	return ed25519.Sign(i.private, message)
}

// Verify checks that `sig` is a valid signature of `message` under the
// given AgentID's public key. This is how every other agent (or the
// network) checks "did this agent really do/say this" without any
// central authority.
func Verify(id AgentID, message, sig []byte) (bool, error) {
	pubBytes, err := hex.DecodeString(string(id))
	if err != nil {
		return false, errors.New("invalid agent id: not valid hex")
	}
	if len(pubBytes) != ed25519.PublicKeySize {
		return false, errors.New("invalid agent id: wrong key length")
	}
	pub := ed25519.PublicKey(pubBytes)
	return ed25519.Verify(pub, message, sig), nil
}
