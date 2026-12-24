package utils

import (
	"flag"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// keyCtx returns a CLI context with the kty, curve, and size flags defined. Use
// ctx.Set to set a flag so that ctx.IsSet reports it as provided.
func keyCtx(t *testing.T) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("test", 0)
	_ = set.String("kty", "", "")
	_ = set.String("curve", "", "")
	_ = set.Int("size", 0, "")
	return cli.NewContext(&cli.App{}, set, nil)
}

func TestGetKeyDetailsFromCLI_MLDSAComposite(t *testing.T) {
	composite := []string{"ML-DSA-44-ED25519"}

	t.Run("accepted when opted in", func(t *testing.T) {
		ctx := keyCtx(t)
		require.NoError(t, ctx.Set("kty", "ML-DSA-44-ED25519"))

		kty, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size", composite...)
		require.NoError(t, err)
		assert.Equal(t, "ML-DSA-44-ED25519", kty)
	})

	t.Run("size is incompatible", func(t *testing.T) {
		ctx := keyCtx(t)
		require.NoError(t, ctx.Set("kty", "ML-DSA-44-ED25519"))
		require.NoError(t, ctx.Set("size", "2048"))

		_, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size", composite...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--size")
		assert.Contains(t, err.Error(), "incompatible")
	})

	t.Run("curve is incompatible", func(t *testing.T) {
		ctx := keyCtx(t)
		require.NoError(t, ctx.Set("kty", "ML-DSA-44-ED25519"))
		require.NoError(t, ctx.Set("curve", "P-256"))

		_, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size", composite...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--curve")
		assert.Contains(t, err.Error(), "incompatible")
	})
}

// TestGetKeyDetailsFromCLI_MLDSACompositeWithoutOptIn proves the hybrid type is
// rejected when a command does not pass it, keeping it out of the x.509,
// certificate, and crypto commands.
func TestGetKeyDetailsFromCLI_MLDSACompositeWithoutOptIn(t *testing.T) {
	ctx := keyCtx(t)
	require.NoError(t, ctx.Set("kty", "ML-DSA-44-ED25519"))

	_, _, _, err := GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size")
	require.Error(t, err)
	// The error lists the accepted types, and ML-DSA-44-ED25519 is not one of them.
	assert.Contains(t, err.Error(), "invalid value 'ML-DSA-44-ED25519' for flag '--kty'")
	assert.NotContains(t, err.Error(), "and ML-DSA-44-ED25519")
}
