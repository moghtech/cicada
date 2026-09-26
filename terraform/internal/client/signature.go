package client

// Signed requests: a Cicada signing key authenticates each request by
// signing it, as mogh_auth_client::signature::sign_request does. The
// signature is the first message of a Noise_IK_25519_ChaChaPoly_BLAKE2s
// handshake (an empty payload): the initiator is the signing key, the
// responder Core's key (known in advance), and the prologue binds the
// request (method, path, timestamp, body hash). Core runs the responder
// side with its private key and learns the signer's public key; the
// private key never leaves this process.
//
// The handshake is written out here (x/crypto's blake2s and
// chacha20poly1305 plus the standard library) rather than taken from a
// Noise library: one message, pinned byte for byte by the test vectors
// Rust's snow produced (signature_test.go).

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	apiTypeHeader      = "X-Api-Type"
	apiSignatureHeader = "X-Api-Signature"
	apiTimestampHeader = "X-Api-Timestamp"

	noiseProtocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"
	// e (32) + encrypted s (32 + 16 tag) + encrypted empty payload (16 tag).
	signatureLen = 96
)

var oidX25519 = asn1.ObjectIdentifier{1, 3, 101, 110}

// b64 is the encoding mogh uses (data_encoding::BASE64): standard
// alphabet, padded, strict.
var b64 = base64.StdEncoding.Strict()

// prologue is `{METHOD}|{path_and_query}|{timestamp}|{hex sha256(body)}`
// (mogh_auth_client::signature::pki_auth_prologue). pathAndQuery is the
// path Core receives, timestampMs unix milliseconds, body exactly the
// bytes sent.
func prologue(method, pathAndQuery string, timestampMs int64, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.ToUpper(method) + "|" + pathAndQuery + "|" +
		strconv.FormatInt(timestampMs, 10) + "|" + hex.EncodeToString(sum[:])
}

// parsePrivateKey reads an X25519 private key in pkcs8, PEM or base64
// der (v1 or v2): what CreateSigningKey returns, or
// `openssl genpkey -algorithm X25519` writes. mogh_pki also takes an
// input of 32 characters or fewer as the raw scalar; that form (no
// key derivation, easy to mistake for a password) is refused here.
func parsePrivateKey(s string) ([32]byte, error) {
	var raw [32]byte
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return raw, errors.New("the private key is empty")
	}
	var der []byte
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return raw, errors.New("the private key is not valid PEM")
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = b64.DecodeString(trimmed); err != nil {
			return raw, errors.New("the private key is neither PEM nor base64 pkcs8 der")
		}
	}
	return parsePKCS8(der)
}

// oneAsymmetricKey is rfc 5958's (pkcs8 v2); v1 is the subset without
// the optional fields.
type oneAsymmetricKey struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue `asn1:"optional,tag:0"`
	PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
}

func parsePKCS8(der []byte) ([32]byte, error) {
	var raw [32]byte
	var key oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil {
		return raw, fmt.Errorf("the private key is not pkcs8 der: %w", err)
	}
	if len(rest) != 0 {
		return raw, errors.New("the private key has trailing data after its pkcs8 der")
	}
	if !key.Algo.Algorithm.Equal(oidX25519) {
		return raw, errors.New("the private key is not an X25519 key")
	}
	var octet []byte
	rest, err = asn1.Unmarshal(key.PrivateKey, &octet)
	if err != nil || len(rest) != 0 {
		return raw, errors.New("the private key's inner octet string is invalid")
	}
	if len(octet) != 32 {
		return raw, fmt.Errorf("the raw private key should be 32 bytes, got %d", len(octet))
	}
	copy(raw[:], octet)
	return raw, checkScalar(raw)
}

// checkScalar refuses a key which clamps to the all zero scalar (a
// publicly known key).
func checkScalar(raw [32]byte) error {
	bits := (raw[0] & 0xf8) | (raw[31] & 0x3f)
	for _, b := range raw[1:31] {
		bits |= b
	}
	if subtle.ConstantTimeByteEq(bits, 0) == 1 {
		return errors.New("the private key is all zero, a publicly known key")
	}
	return nil
}

// parsePublicKey reads an X25519 public key in spki, PEM or base64 der
// (Core serves it as the latter at GET /public_key).
func parsePublicKey(s string) ([32]byte, error) {
	var raw [32]byte
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return raw, errors.New("the public key is empty")
	}
	var der []byte
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return raw, errors.New("the public key is not valid PEM")
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = b64.DecodeString(trimmed); err != nil {
			return raw, errors.New("the public key is neither PEM nor base64 spki der")
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return raw, fmt.Errorf("the public key is not spki der: %w", err)
	}
	x, ok := pub.(*ecdh.PublicKey)
	if !ok || x.Curve() != ecdh.X25519() {
		return raw, errors.New("the public key is not an X25519 key")
	}
	copy(raw[:], x.Bytes())
	return raw, checkRawPublicKey(raw[:])
}

var lowOrderPoints = [][32]byte{
	{},
	{1},
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

// checkRawPublicKey mirrors mogh_pki: 32 bytes, canonical (top bit
// clear, below 2^255 - 19), not a low order point.
func checkRawPublicKey(pub []byte) error {
	if len(pub) != 32 {
		return fmt.Errorf("the raw public key should be 32 bytes, got %d", len(pub))
	}
	atLeastP := pub[31] == 0x7f && pub[0] >= 0xed
	for _, b := range pub[1:31] {
		atLeastP = atLeastP && b == 0xff
	}
	if pub[31]&0x80 != 0 || atLeastP {
		return errors.New("the public key is not a canonical X25519 encoding")
	}
	for _, p := range lowOrderPoints {
		if subtle.ConstantTimeCompare(pub, p[:]) == 1 {
			return errors.New("the public key is a low order X25519 point")
		}
	}
	return nil
}

// spkiPublicKey is the base64 spki der public key of a private key, the
// form Core stores and lists signing keys by.
func spkiPublicKey(private [32]byte) (string, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(der), nil
}

// symmetricState is the Noise SymmetricState (BLAKE2s, ChaChaPoly).
type symmetricState struct {
	ck, h, k [32]byte
	n        uint64
}

func newBlake2s() hash.Hash {
	h, _ := blake2s.New256(nil) // only errors on a key over 32 bytes
	return h
}

func hmacBlake2s(key []byte, data ...[]byte) []byte {
	m := hmac.New(newBlake2s, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func newSymmetricState() *symmetricState {
	s := &symmetricState{}
	// The protocol name is 33 bytes, longer than HASHLEN: hashed.
	s.h = blake2s.Sum256([]byte(noiseProtocolName))
	s.ck = s.h
	return s
}

func (s *symmetricState) mixHash(data []byte) {
	hh := newBlake2s()
	hh.Write(s.h[:])
	hh.Write(data)
	copy(s.h[:], hh.Sum(nil))
}

// mixKey is HKDF(ck, ikm) with HMAC-BLAKE2s: ck, k = output 1, 2.
func (s *symmetricState) mixKey(ikm []byte) {
	temp := hmacBlake2s(s.ck[:], ikm)
	out1 := hmacBlake2s(temp, []byte{0x01})
	out2 := hmacBlake2s(temp, out1, []byte{0x02})
	copy(s.ck[:], out1)
	copy(s.k[:], out2)
	s.n = 0
}

// nonce is 4 zero bytes, then the counter little endian.
func (s *symmetricState) nonce() []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], s.n)
	return nonce[:]
}

func (s *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(s.k[:])
	if err != nil {
		return nil, err
	}
	c := aead.Seal(nil, s.nonce(), plaintext, s.h[:])
	s.n++
	s.mixHash(c)
	return c, nil
}

func x25519(private, public []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	// Errors on an all zero output (a low order point).
	return priv.ECDH(pub)
}

// handshakeMessage writes Noise IK message 1 (-> e, es, s, ss, with an
// empty payload). ephemeral must be 32 fresh random bytes; tests fix it
// to compare against snow's output.
func handshakeMessage(private, serverPublic [32]byte, prologue []byte, ephemeral [32]byte) ([]byte, error) {
	if err := checkScalar(private); err != nil {
		return nil, err
	}
	if err := checkRawPublicKey(serverPublic[:]); err != nil {
		return nil, fmt.Errorf("invalid core public key: %w", err)
	}
	s := newSymmetricState()
	s.mixHash(prologue)
	s.mixHash(serverPublic[:]) // responder pre-message: <- s

	e, err := ecdh.X25519().NewPrivateKey(ephemeral[:])
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, signatureLen)
	// e
	ePub := e.PublicKey().Bytes()
	msg = append(msg, ePub...)
	s.mixHash(ePub)
	// es
	dh, err := x25519(ephemeral[:], serverPublic[:])
	if err != nil {
		return nil, err
	}
	s.mixKey(dh)
	// s
	static, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return nil, err
	}
	c, err := s.encryptAndHash(static.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	msg = append(msg, c...)
	// ss
	if dh, err = x25519(private[:], serverPublic[:]); err != nil {
		return nil, err
	}
	s.mixKey(dh)
	// The empty payload: a 16 byte tag authenticating the transcript.
	if c, err = s.encryptAndHash(nil); err != nil {
		return nil, err
	}
	return append(msg, c...), nil
}

// signRequest is the X-Api-Signature value for a request (base64 of the
// 96 byte handshake message), mogh_auth_client::signature::sign_request.
// rng supplies the ephemeral key: crypto/rand outside tests.
func signRequest(rng io.Reader, private, serverPublic [32]byte, method, pathAndQuery string, timestampMs int64, body []byte) (string, error) {
	var ephemeral [32]byte
	if _, err := io.ReadFull(rng, ephemeral[:]); err != nil {
		return "", fmt.Errorf("failed to generate an ephemeral key: %w", err)
	}
	msg, err := handshakeMessage(private, serverPublic, []byte(prologue(method, pathAndQuery, timestampMs, body)), ephemeral)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(msg), nil
}
