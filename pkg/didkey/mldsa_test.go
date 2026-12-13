package didkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/multiformats/go-multibase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "write golden did:key files to testdata")

func mustGen(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return priv
}

func TestMLDSA65RoundTrip(t *testing.T) {
	priv := mustGen(t, mldsa.MLDSA65())
	k, err := FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	got, err := Decode(k.DIDKey())
	require.NoError(t, err)
	assert.Equal(t, priv.PublicKey().Bytes(), got.Compressed())
	assert.Equal(t, "ML-DSA-65", got.Algorithm())
	assert.True(t, got.IsPostQuantum())
	assert.Equal(t, CodecMLDSA65, got.Codec())
}

func TestMLDSA87RoundTrip(t *testing.T) {
	priv := mustGen(t, mldsa.MLDSA87())
	k, err := FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	got, err := Decode(k.DIDKey())
	require.NoError(t, err)
	assert.Equal(t, priv.PublicKey().Bytes(), got.Compressed())
	assert.Equal(t, "ML-DSA-87", got.Algorithm())
	assert.True(t, got.IsPostQuantum())
	assert.LessOrEqual(t, len(k.DIDKey()), MaxLength)
}

func TestMLDSA44Rejected(t *testing.T) {
	priv := mustGen(t, mldsa.MLDSA44())
	_, err := FromMLDSA(priv.PublicKey())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ML-DSA-44 not accepted")

	multikey := append(multicodecVarint(0x1210), priv.PublicKey().Bytes()...)
	enc, err := multibase.Encode(multibase.Base58BTC, multikey)
	require.NoError(t, err)
	_, err = Decode("did:key:" + enc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported multicodec: 0x1210")
}

func signCtx(t *testing.T, priv *mldsa.PrivateKey, msg []byte, ctx string) string {
	t.Helper()
	sig, err := priv.Sign(nil, msg, &mldsa.Options{Context: ctx})
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sig)
}

func TestMLDSAVerifyContext(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		priv := mustGen(t, params)
		k, err := FromMLDSA(priv.PublicKey())
		require.NoError(t, err)
		msg := []byte("hello")
		sig := signCtx(t, priv, msg, "did:dimo/test")
		require.NoError(t, k.VerifyContext(msg, sig, "did:dimo/test"))
		assert.Error(t, k.VerifyContext(msg, sig, "did:dimo/other"))
		assert.Error(t, k.Verify(msg, sig))
		assert.Error(t, k.VerifyContext([]byte("tampered"), sig, "did:dimo/test"))

		emptySig := signCtx(t, priv, msg, "")
		assert.NoError(t, k.Verify(msg, emptySig))
	}
}

func TestMLDSASignatureLength(t *testing.T) {
	priv := mustGen(t, mldsa.MLDSA65())
	k, err := FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	sig, err := priv.Sign(nil, []byte("m"), &mldsa.Options{Context: "c"})
	require.NoError(t, err)
	short := base64.RawURLEncoding.EncodeToString(sig[:len(sig)-1])
	err = k.VerifyContext([]byte("m"), short, "c")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature length")
}

func TestECDSARejectsContext(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k, err := FromECDSA(&key.PublicKey)
	require.NoError(t, err)
	err = k.VerifyContext([]byte("m"), "AAAA", "x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "context not supported for ECDSA")
}

func TestClassicalAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p, err := FromECDSA(&key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, "ES256", p.Algorithm())
	assert.False(t, p.IsPostQuantum())

	pk, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	s := FromSecp256k1(pk.PubKey())
	assert.Equal(t, "ES256K", s.Algorithm())
	assert.False(t, s.IsPostQuantum())
}

func goldenKey(t *testing.T, params mldsa.Parameters) string {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv, err := mldsa.NewPrivateKey(params, seed)
	require.NoError(t, err)
	k, err := FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	return k.DIDKey()
}

func TestMLDSAGoldenVectors(t *testing.T) {
	cases := map[string]mldsa.Parameters{
		"mldsa65-seed00.didkey": mldsa.MLDSA65(),
		"mldsa87-seed00.didkey": mldsa.MLDSA87(),
	}
	for name, params := range cases {
		got := goldenKey(t, params)
		path := filepath.Join("testdata", name)
		if *update {
			require.NoError(t, os.WriteFile(path, []byte(got+"\n"), 0o644))
		}
		want, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, strings.TrimSpace(string(want)), got, name)
	}
}

func TestMLDSANonCanonicalRejected(t *testing.T) {
	priv := mustGen(t, mldsa.MLDSA65())
	raw := priv.PublicKey().Bytes()

	trailing := append(append(multicodecVarint(uint64(CodecMLDSA65)), raw...), 0x00)
	enc, err := multibase.Encode(multibase.Base58BTC, trailing)
	require.NoError(t, err)
	_, err = Decode("did:key:" + enc)
	assert.Error(t, err)

	// Non-minimal varint: 0x1211 padded with a redundant zero group.
	v := multicodecVarint(uint64(CodecMLDSA65))
	v[len(v)-1] |= 0x80
	v = append(v, 0x00)
	enc, err = multibase.Encode(multibase.Base58BTC, append(v, raw...))
	require.NoError(t, err)
	_, err = Decode("did:key:" + enc)
	assert.Error(t, err)
}
