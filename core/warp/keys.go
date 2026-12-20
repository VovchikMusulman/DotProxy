package warp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

type KeyPair struct {
	PrivateKeyBase64 string `json:"private_key"`
	PublicKeyBase64  string `json:"public_key"`
}

// GenerateKeyPair creates a fresh Curve25519 WireGuard keypair for Cloudflare WARP registration.
func GenerateKeyPair() (*KeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return nil, err
	}
	// Standard WireGuard Curve25519 clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}

	return &KeyPair{
		PrivateKeyBase64: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKeyBase64:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

func GenerateKeyPairJSON() (string, error) {
	kp, err := GenerateKeyPair()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(kp)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func base64ToHexKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid 32-byte base64 key")
	}
	return hex.EncodeToString(raw), nil
}

func decodeClientID(b64 string) [3]byte {
	var out [3]byte
	if b64 == "" {
		return out
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err == nil && len(raw) >= 3 {
		copy(out[:], raw[:3])
	}
	return out
}
