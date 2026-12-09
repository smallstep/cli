package sshutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/mldsa"
)

func Test_parseECDSA(t *testing.T) {
	t.Run("p256", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-256", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp256", pub.Type())

		got, err := parseECDSA(pub.Marshal())
		require.NoError(t, err)

		require.Equal(t, elliptic.P256(), got.Curve)
		require.True(t, got.Equal(ek.Public()))
	})

	t.Run("p384", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-384", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp384", pub.Type())

		got, err := parseECDSA(pub.Marshal())
		require.NoError(t, err)

		require.Equal(t, elliptic.P384(), got.Curve)
		require.True(t, got.Equal(ek.Public()))
	})

	t.Run("p521", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-521", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp521", pub.Type())

		got, err := parseECDSA(pub.Marshal())
		require.NoError(t, err)

		require.Equal(t, elliptic.P521(), got.Curve)
		require.True(t, got.Equal(ek.Public()))
	})

	t.Run("unmarshal-error", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-256", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp256", pub.Type())

		b := pub.Marshal()
		b = b[:len(b)-10] // shorter than expected key

		got, err := parseECDSA(b)
		require.Error(t, err)
		require.EqualError(t, err, "error unmarshaling public key: ssh: short read")
		require.Nil(t, got)
	})

	t.Run("invalid-curve", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-256", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp256", pub.Type())

		b := pub.Marshal()
		b = bytes.ReplaceAll(b, []byte("nistp256"), []byte("nistp255")) // set unknown curve

		got, err := parseECDSA(b)
		require.Error(t, err)
		require.EqualError(t, err, "unsupported curve nistp255")
		require.Nil(t, got)
	})

	t.Run("invalid-key", func(t *testing.T) {
		k, err := keyutil.GenerateKey("EC", "P-256", 0)
		require.NoError(t, err)

		ek := k.(*ecdsa.PrivateKey)
		pub, err := ssh.NewPublicKey(ek.Public())
		require.NoError(t, err)
		require.Equal(t, "ecdsa-sha2-nistp256", pub.Type())

		b := pub.Marshal()
		start, end := len(b)-65, len(b)
		zeroes := make([]byte, end-start)
		copy(b[start:end], zeroes) // zeroize the key

		got, err := parseECDSA(b)
		require.Error(t, err)
		require.EqualError(t, err, "failed to create key: ecdsa: invalid uncompressed public key")
		require.Nil(t, got)
	})
}

// TestSupportsOpenSSHPrivateKey checks the decision for writing a private key
// in the OpenSSH format. The hybrid ML-DSA and Ed25519 key is supported, but a
// pure ML-DSA key is not, because it has no OpenSSH key type.
func TestSupportsOpenSSHPrivateKey(t *testing.T) {
	tests := []struct {
		name string
		key  any
		want bool
	}{
		{"rsa", new(rsa.PrivateKey), true},
		{"ecdsa", new(ecdsa.PrivateKey), true},
		{"ed25519", ed25519.PrivateKey{}, true},
		{"ed25519 pointer", new(ed25519.PrivateKey), true},
		{"composite", new(ssh.CompositePrivateKey), true},
		{"pure mldsa", new(mldsa.PrivateKey), false},
		{"other", new(int), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SupportsOpenSSHPrivateKey(tt.key))
		})
	}
}

// TestPublicKey_MLDSAComposite verifies PublicKey unwraps the composite public
// key instead of reporting it unsupported. It requires mldsa.Supported.
func TestPublicKey_MLDSAComposite(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("ML-DSA is not available in this build")
	}
	pub, _, err := keyutil.GenerateKeyPair("ML-DSA-44-ED25519", "", 0)
	require.NoError(t, err)

	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, ssh.KeyAlgoMLDSA44Ed25519, sshPub.Type())

	got, err := PublicKey(sshPub)
	require.NoError(t, err)
	_, ok := got.(*ssh.CompositePublicKey)
	require.True(t, ok, "PublicKey should unwrap to *ssh.CompositePublicKey")
}

// TestPublicKeyTypeAndSize_MLDSA checks the reported type and size for the
// ML-DSA key types. The size is the public key size in bytes, matching
// go.step.sm/crypto/sshutil.FormatFingerprint.
func TestPublicKeyTypeAndSize_MLDSA(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("ML-DSA is not available in this build")
	}
	tests := []struct {
		kty      string
		wantType string
		wantSize int
	}{
		{"ML-DSA-44", "ML-DSA-44", 1312},
		{"ML-DSA-65", "ML-DSA-65", 1952},
		{"ML-DSA-87", "ML-DSA-87", 2592},
		{"ML-DSA-44-ED25519", "ML-DSA-44-ED25519", 1344},
	}
	for _, tt := range tests {
		t.Run(tt.kty, func(t *testing.T) {
			pub, _, err := keyutil.GenerateKeyPair(tt.kty, "", 0)
			require.NoError(t, err)
			sshPub, err := ssh.NewPublicKey(pub)
			require.NoError(t, err)

			typ, size, err := publicKeyTypeAndSize(sshPub)
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, typ)
			assert.Equal(t, tt.wantSize, size)
		})
	}
}
