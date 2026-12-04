package client

// Signed requests: a Cicada signing key authenticates each request by
// signing it, as mogh_auth_client::signature::signed_request_headers
// does. The signature covers a message naming the request: the host of
// the Core it is for, the method, path, timestamp, a nonce and the
// body hash. It is sent with the host, the timestamp, the nonce and
// the signing key's public key, each once and in the one form Core
// takes. Core verifies it with that public key alone, which has to be
// one it stores: nothing Core holds could sign for a client, and the
// private key never leaves this process.
//
// By default a request carries two signatures (SignatureHybrid,
// mogh_auth_client's SignatureScheme::Hybrid): the Ed25519 one, and
// one by the ML-DSA-65 key (FIPS 204) every Ed25519 key has, derived
// from its seed (postQuantumKey, mogh_pki::pq). A quantum computer
// which finds the Ed25519 private key from its public key still can
// not make the second. Both are over hybridSignedMessage, which names
// both public keys, and the ML-DSA-65 public key goes along in
// X-Api-Pq-Public-Key. Core keeps the fingerprint of that key with the
// signing key (registered as `<public key>.<fingerprint>`, or from the
// first request signed with both) and from then on takes no request
// of the key signed with the Ed25519 key alone. SignatureEd25519 signs
// that way, for a Core from before post-quantum signatures.
//
// All of it is the standard library's. The messages and the Ed25519
// signature (deterministic) are pinned byte for byte by the test
// vectors shared with Rust, and the ML-DSA-65 signatures (randomized)
// of other implementations verify (signature_test.go).

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	apiTypeHeader      = "X-Api-Type"
	apiPublicKeyHeader = "X-Api-Public-Key"
	apiHostHeader      = "X-Api-Host"
	apiTimestampHeader = "X-Api-Timestamp"
	apiNonceHeader     = "X-Api-Nonce"
	apiSignatureHeader = "X-Api-Signature"
	// The ML-DSA-65 public key of a request with a hybrid signature
	// (mogh_auth_client::signature::API_PQ_PUBLIC_KEY_HEADER): base64
	// spki der, pqPublicKeyLen characters. Its presence is what says a
	// request is signed with both keys.
	apiPQPublicKeyHeader = "X-Api-Pq-Public-Key"

	// The first line of every signed message
	// (mogh_auth_client::signature::SIGNED_REQUEST_VERSION): a
	// signature made with the same key for anything else never
	// verifies as a request.
	signedRequestVersion = "MOGH1-ED25519"
	// The first line of every message a hybrid signature is over
	// (mogh_auth_client::signature::HYBRID_SIGNED_REQUEST_VERSION).
	hybridSignedRequestVersion = "MOGH2-ED25519-MLDSA65"

	// The longest host a request is signed for: a name of 253
	// characters, a trailing dot and a port.
	maxHostLen = 260
)

// The ML-DSA-65 key of a signing key (mogh_pki::pq).
const (
	// What its seed is derived from the Ed25519 seed with
	// (mogh_pki::pq::seed_of_signature_key): HKDF-SHA256, no salt.
	pqSeedInfo = "mogh_pki ML-DSA-65 seed v1"
	// The length of the base64 spki der of the public key (1974 bytes).
	pqPublicKeyLen = (pqSpkiLen + 2) / 3 * 4
	// The spki der of the public key: pqSpkiPrefix, then the key.
	pqSpkiLen = 22 + mldsa.MLDSA65PublicKeySize
	// FingerprintLen is the length of a post-quantum fingerprint: the
	// base64 of a sha256.
	FingerprintLen = 44
	// The length of a hybrid signature: the Ed25519 signature, then
	// the ML-DSA-65 one (3373 bytes, 4500 characters of base64).
	hybridSignatureLen = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	// What separates a public key from the fingerprint of its
	// ML-DSA-65 key in a registration string
	// (mogh_pki::pq::HYBRID_SEPARATOR): no base64 character.
	hybridSeparator = "."
)

// pqSpkiPrefix is the spki der of an ML-DSA-65 public key up to the key
// bytes (RFC 9881: algorithm 2.16.840.1.101.3.4.3.18, no parameters),
// as mogh_pki writes it.
var pqSpkiPrefix = []byte{
	0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
	0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
}

// SignatureScheme is how requests are signed with a signing key
// (mogh_auth_client::signature::SignatureScheme).
type SignatureScheme string

const (
	// SignatureHybrid signs every request with both keys of the
	// signing key, Ed25519 and ML-DSA-65: six headers. The default
	// (the zero value too).
	SignatureHybrid SignatureScheme = "hybrid"
	// SignatureEd25519 signs with the Ed25519 key alone: five headers,
	// what a Core from before post-quantum signatures takes. Core
	// refuses it for a key enrolled for post-quantum signatures.
	SignatureEd25519 SignatureScheme = "ed25519"
)

// b64 is the encoding mogh uses (data_encoding::BASE64): standard
// alphabet, padded, strict.
var b64 = base64.StdEncoding.Strict()

// signedMessage is what a request signature covers
// (mogh_auth_client::signature::SignedRequest::message), one line
// each, joined by `\n` without a trailing one:
//
//	MOGH1-ED25519
//	{host}
//	{METHOD}
//	{path_and_query}
//	{timestamp}
//	{nonce}
//	{hex sha256(body)}
//
// Every field is signed as it is given: host is Core's as signingHost
// derives it (the X-Api-Host value), method the request's as it is
// sent (methods are case sensitive), pathAndQuery the path Core
// receives, timestampMs (unix milliseconds) and nonce the values of
// their headers, body exactly the bytes sent (none hashes as empty
// input).
func signedMessage(host, method, pathAndQuery string, timestampMs int64, nonce string, body []byte) string {
	return strings.Join(append([]string{signedRequestVersion}, requestLines(host, method, pathAndQuery, timestampMs, nonce, body)...), "\n")
}

// hybridSignedMessage is what both signatures of a hybrid signature
// cover (mogh_auth_client::signature::SignedRequest::hybrid_message):
// the two public keys, then the request as signedMessage has it, one
// line each, joined by `\n` without a trailing one:
//
//	MOGH2-ED25519-MLDSA65
//	{public key}
//	{post-quantum fingerprint}
//	{host}
//	{METHOD}
//	{path_and_query}
//	{timestamp}
//	{nonce}
//	{hex sha256(body)}
//
// publicKey is the Ed25519 public key as X-Api-Public-Key carries it
// (base64 spki der), fingerprint the one of the ML-DSA-65 key
// X-Api-Pq-Public-Key carries: each signature covers both keys, so
// neither is good next to another key.
func hybridSignedMessage(publicKey, fingerprint, host, method, pathAndQuery string, timestampMs int64, nonce string, body []byte) string {
	head := []string{hybridSignedRequestVersion, publicKey, fingerprint}
	return strings.Join(append(head, requestLines(host, method, pathAndQuery, timestampMs, nonce, body)...), "\n")
}

// requestLines are the lines naming the request, which both messages
// end with.
func requestLines(host, method, pathAndQuery string, timestampMs int64, nonce string, body []byte) []string {
	sum := sha256.Sum256(body)
	return []string{
		host,
		method,
		pathAndQuery,
		strconv.FormatInt(timestampMs, 10),
		nonce,
		hex.EncodeToString(sum[:]),
	}
}

// signingHost is the host requests to the Core at u (an address as
// parseAddress reads it) are signed for and X-Api-Host names, as
// mogh_auth_client::signature::url_host derives it: the lowercase
// `host[:port]` of the address, without the port when it is the
// default of the scheme. `https://Example.com/` is `example.com`,
// `http://10.0.0.5:9120` is `10.0.0.5:9120` and `http://[::1]:80` is
// `[::1]`; a path prefix is no part of it.
//
// Core derives the hosts it accepts signatures for the same way, from
// the origins it is configured with, and goes by the host a request
// is signed for, wherever it arrives: only this string has to match.
// url_host reads an address by the url standard, which has one
// spelling of a host. An IPv6 address is signed in that spelling. A
// host the standard spells another way than the request is made to is
// refused, rather than signed as one Core can not have (or one another
// server answers to): a name outside of ASCII (Core has it in its
// punycode form), and an IPv4 address written any other way than as
// four decimal numbers.
func signingHost(u *url.URL) (string, error) {
	var defaultPort uint64
	switch u.Scheme {
	case "https":
		defaultPort = 443
	case "http":
		defaultPort = 80
	default:
		return "", errors.New("the address must be an http:// or https:// url, eg. https://cicada.example.com")
	}
	// Checked before anything is lowercased: the lowercase of some
	// characters outside of ASCII is an ASCII letter (U+0130 is `i`,
	// the Kelvin sign U+212A `k`), and the request goes to the
	// punycode form of the name, which is another host.
	name := u.Hostname()
	if !isASCII(name) {
		return "", errors.New("the host of the address has characters outside of ASCII: write it in its punycode (xn--) form")
	}
	host := lowerASCII(name)
	switch {
	case host == "":
		return "", errors.New("the address names no host, expected eg. https://cicada.example.com")
	case strings.HasPrefix(u.Host, "["):
		// An IPv6 address, which keeps its brackets.
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", errors.New("the host of the address is not an IPv6 address (one without a zone)")
		}
		host = "[" + ipv6Text(addr) + "]"
	case strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "":
		return "", errors.New("the host of the address is not a host name or ip address: " +
			"it has other characters than letters, digits, `.`, `-` and `_`")
	case endsInNumber(host):
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is4() {
			return "", errors.New("the host of the address ends in a number, which makes it an IPv4 address: " +
				"write it as four decimal numbers, eg. 10.0.0.5")
		}
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", errors.New("the port of the address is not a port number")
		}
		if number != defaultPort {
			host += ":" + strconv.FormatUint(number, 10)
		}
	}
	if !validHost(host) {
		return "", fmt.Errorf("the host of the address is longer than a host name is (%d characters)", maxHostLen)
	}
	return host, nil
}

// validHost reports whether host has the form a request is signed for
// and X-Api-Host names (mogh_auth_client::signature::valid_host): a
// lowercase `host[:port]` of at most maxHostLen letters, digits, `.`,
// `-` and `_`, and the `[`, `]` and `:` of an IPv6 address and a port.
func validHost(host string) bool {
	return host != "" && len(host) <= maxHostLen &&
		strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-_:[]") == ""
}

// isASCII reports whether s has no byte outside of ASCII.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// lowerASCII lowercases the ASCII letters of s and nothing else:
// strings.ToLower also changes characters outside of ASCII, some of
// them into ASCII letters.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ipv6Text is an IPv6 address as the url standard writes it: lowercase,
// its longest run of zero groups as `::`, and an IPv4-mapped address
// in hex groups like any other (`::ffff:102:304`).
func ipv6Text(addr netip.Addr) string {
	if addr.Is4In6() {
		b := addr.As16()
		return fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
	}
	return addr.String()
}

// endsInNumber reports whether the url standard reads a (lowercase)
// host as an IPv4 address: its last label, a trailing dot aside, is a
// number, decimal or 0x hexadecimal. It takes more spellings of one
// than a request can be made to (`127.1`, `0x7f.0.0.1`, the octal
// `010.0.0.5`).
func endsInNumber(host string) bool {
	host = strings.TrimSuffix(host, ".")
	last := host[strings.LastIndexByte(host, '.')+1:]
	if digits, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(digits, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

// Why a private key is refused. The texts are fixed: none repeats any
// of the key, nor what a parser says about its bytes.
var (
	// ErrPublicKey is CheckSigningKey's for a public key given in place
	// of the private one.
	ErrPublicKey = errors.New("it is a public key: set the private key of the signing key")
	// ErrX25519Key is CheckSigningKey's for an X25519 private key, as
	// `openssl genpkey -algorithm X25519` writes it: a key, of another
	// algorithm than requests are signed with.
	ErrX25519Key = errors.New("it is an X25519 key: a signing key is an Ed25519 key " +
		"(as created on the profile page, or with `openssl genpkey -algorithm ed25519`)")

	errKeyEmpty     = errors.New("the private key is empty")
	errKeyPEM       = errors.New("the private key is not valid PEM")
	errKeyEncoding  = errors.New("the private key is neither PEM nor base64 pkcs8 der")
	errKeyNotPKCS8  = errors.New("the private key is not pkcs8 der")
	errKeyTrailing  = errors.New("the private key has trailing data after its pkcs8 der")
	errKeyAlgorithm = errors.New("the private key is not an Ed25519 key")
	errKeyZero      = errors.New("the private key is all zero, a publicly known key")
)

// CheckSigningKey reports why s is not the private key of a signing
// key as Config.SigningKey takes it (an Ed25519 key in pkcs8, PEM or
// base64 der), nil when it is one. No error repeats any of s;
// ErrX25519Key and ErrPublicKey tell the two mix-ups apart.
func CheckSigningKey(s string) error {
	_, err := parsePrivateKey(s)
	return err
}

// parsePrivateKey reads an Ed25519 private key in pkcs8, PEM or base64
// der (v1 or v2): what CreateSigningKey returns, or
// `openssl genpkey -algorithm ed25519` writes. mogh_pki also takes an
// input of 32 characters or fewer as the raw seed; that form (no key
// derivation, easy to mistake for a password) is refused here.
func parsePrivateKey(s string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, errKeyEmpty
	}
	var der []byte
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errKeyPEM
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = b64.DecodeString(trimmed); err != nil {
			return nil, errKeyEncoding
		}
	}
	return parsePKCS8(der)
}

// pkcs8 is how every pkcs8 der starts (rfc 5958, v1 and v2 alike), read
// for the algorithm of its key.
type pkcs8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

var (
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidX25519  = asn1.ObjectIdentifier{1, 3, 101, 110}
)

// parsePKCS8 reads the Ed25519 key of a pkcs8 der (rfc 5958: v1, or v2
// with its optional fields). The asn1 / x509 errors are not passed on:
// they describe the bytes they met, which are the key's when it is
// given in another form.
func parsePKCS8(der []byte) (ed25519.PrivateKey, error) {
	// x509 reads past trailing data: checked here.
	var whole asn1.RawValue
	rest, err := asn1.Unmarshal(der, &whole)
	if err != nil {
		return nil, errKeyNotPKCS8
	}
	if len(rest) != 0 {
		return nil, errKeyTrailing
	}
	var head pkcs8
	if _, err := asn1.Unmarshal(der, &head); err != nil {
		if _, publicErr := x509.ParsePKIXPublicKey(der); publicErr == nil {
			return nil, ErrPublicKey
		}
		return nil, errKeyNotPKCS8
	}
	switch {
	case head.Algorithm.Algorithm.Equal(oidX25519):
		return nil, ErrX25519Key
	case !head.Algorithm.Algorithm.Equal(oidEd25519):
		return nil, errKeyAlgorithm
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errKeyNotPKCS8
	}
	if err := checkSeed(key.Seed()); err != nil {
		return nil, err
	}
	return key, nil
}

// checkSeed refuses the all zero seed (a publicly known key), as
// mogh_pki does.
func checkSeed(seed []byte) error {
	var bits byte
	for _, b := range seed {
		bits |= b
	}
	if subtle.ConstantTimeByteEq(bits, 0) == 1 {
		return errKeyZero
	}
	return nil
}

// spkiPublicKey is the base64 spki der public key of a private key, the
// form Core stores and lists signing keys by and X-Api-Public-Key
// carries.
func spkiPublicKey(private ed25519.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(der), nil
}

// newNonce is an X-Api-Nonce value, new for every request: 16 random
// bytes as 32 lowercase hex characters
// (mogh_auth_client::signature::random_nonce). Core takes 16 to 64
// characters of `A-Z a-z 0-9 - _`.
func newNonce() string {
	var raw [16]byte
	// crypto/rand never fails: it ends the process rather than hand
	// out anything but random bytes.
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// signRequest is the X-Api-Signature value for a request (base64 of the
// 64 byte Ed25519 signature over signedMessage),
// mogh_auth_client::signature::sign_request. The same request signs
// the same: the nonce (newNonce outside tests) is what makes every
// signature differ.
func signRequest(private ed25519.PrivateKey, host, method, pathAndQuery string, timestampMs int64, nonce string, body []byte) string {
	message := signedMessage(host, method, pathAndQuery, timestampMs, nonce, body)
	return b64.EncodeToString(ed25519.Sign(private, []byte(message)))
}

// signer is a signing key with everything a signed request carries of
// it, derived once (newSigner): its Ed25519 key and the ML-DSA-65 key
// which goes with it, each with its public key.
type signer struct {
	ed25519 ed25519.PrivateKey
	// publicKey is the Ed25519 public key, base64 spki der: what Core
	// stores and X-Api-Public-Key carries.
	publicKey string
	pq        *mldsa.PrivateKey
	// pqPublicKey is the ML-DSA-65 public key, base64 spki der: what
	// X-Api-Pq-Public-Key carries.
	pqPublicKey string
	// fingerprint is the fingerprint of pqPublicKey, which Core keeps
	// for an enrolled key and the hybrid message names.
	fingerprint string
}

// newSigner derives what requests are signed with from the private key
// of a signing key.
func newSigner(private ed25519.PrivateKey) (*signer, error) {
	public, err := spkiPublicKey(private)
	if err != nil {
		return nil, err
	}
	pq, err := postQuantumKey(private)
	if err != nil {
		return nil, err
	}
	der := pqSpki(pq.PublicKey())
	return &signer{
		ed25519: private, publicKey: public,
		pq: pq, pqPublicKey: b64.EncodeToString(der), fingerprint: fingerprintOf(der),
	}, nil
}

// postQuantumKey is the ML-DSA-65 key of an Ed25519 key
// (mogh_pki::pq::seed_of_signature_key): the key of the seed
//
//	HKDF-SHA256(key: the Ed25519 seed, salt: none,
//	            info: "mogh_pki ML-DSA-65 seed v1", length: 32)
//
// which every implementation derives alike (aws-lc, WebCrypto,
// openssl): the same signing key has the same ML-DSA-65 key wherever
// it is used, and nothing new is stored or handed out.
func postQuantumKey(private ed25519.PrivateKey) (*mldsa.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, private.Seed(), nil, pqSeedInfo, mldsa.PrivateKeySize)
	if err != nil {
		return nil, errors.New("failed to derive the ML-DSA-65 seed of the signing key")
	}
	// mldsa keeps a copy of its own.
	defer clear(seed)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, errors.New("failed to make the ML-DSA-65 key of the signing key")
	}
	return key, nil
}

// pqSpki is the spki der of an ML-DSA-65 public key, as mogh_pki writes
// it (pqSpkiPrefix and the key).
func pqSpki(public *mldsa.PublicKey) []byte {
	return append(append(make([]byte, 0, pqSpkiLen), pqSpkiPrefix...), public.Bytes()...)
}

// fingerprintOf is the fingerprint of an ML-DSA-65 public key
// (mogh_pki::pq::PqPublicKey::fingerprint): the base64 sha256 of its
// spki der, FingerprintLen characters. What Core keeps of the key, and
// what a registration string names.
func fingerprintOf(spkiDer []byte) string {
	sum := sha256.Sum256(spkiDer)
	return b64.EncodeToString(sum[:])
}

// signRequestHybrid is the X-Api-Signature value of a request with a
// hybrid signature (mogh_auth_client::signature::sign_request_hybrid):
// the base64 of the Ed25519 signature followed by the ML-DSA-65 one
// (FIPS 204 ML-DSA.Sign, randomized, with an empty context), both over
// hybridSignedMessage. It goes with X-Api-Pq-Public-Key
// (s.pqPublicKey). The ML-DSA-65 half differs every time, also for the
// same request.
func signRequestHybrid(s *signer, host, method, pathAndQuery string, timestampMs int64, nonce string, body []byte) (string, error) {
	message := []byte(hybridSignedMessage(s.publicKey, s.fingerprint, host, method, pathAndQuery, timestampMs, nonce, body))
	pq, err := s.pq.Sign(nil, message, nil)
	if err != nil || len(pq) != mldsa.MLDSA65SignatureSize {
		return "", errors.New("failed to sign the request with the ML-DSA-65 key of the signing key")
	}
	signature := append(ed25519.Sign(s.ed25519, message), pq...)
	return b64.EncodeToString(signature), nil
}

// HybridPublicKey is a public key as a registration names it
// (mogh_pki::pq::HybridPublicKey): the Ed25519 public key, alone or
// with the fingerprint of the ML-DSA-65 key of its holder. Core
// registers a key named with its fingerprint as enrolled for
// post-quantum signatures: from then on it takes the key's requests
// only signed with both keys.
type HybridPublicKey struct {
	// PublicKey is the Ed25519 public key, base64 spki der: the form
	// Core stores and answers with.
	PublicKey string
	// PostQuantum is the fingerprint of the ML-DSA-65 key
	// (FingerprintLen characters), "" for the public key alone.
	PostQuantum string
}

// String is the registration string: `<public key>.<fingerprint>`, or
// the public key alone.
func (k HybridPublicKey) String() string {
	if k.PostQuantum == "" {
		return k.PublicKey
	}
	return k.PublicKey + hybridSeparator + k.PostQuantum
}

// Why a registration string is refused. Fixed texts: none repeats the
// value (a private key may be given by mistake).
var (
	// ErrFingerprint is ParseHybridPublicKey's for a fingerprint which
	// is not the base64 of 32 bytes.
	ErrFingerprint = errors.New("the post-quantum fingerprint after the `.` is not the base64 of 32 bytes " +
		"(44 characters ending in `=`)")
	errPublicKeyEncoding  = errors.New("the public key is neither PEM nor base64 spki der")
	errPublicKeyNotSpki   = errors.New("the public key is not spki der")
	errPublicKeyAlgorithm = errors.New("the public key is not an Ed25519 public key")
)

// ParseHybridPublicKey reads a public key in any form Core registers
// one in (mogh_pki::pq::HybridPublicKey::parse): an Ed25519 public key,
// base64 spki der or PEM, alone or followed by `.` and the fingerprint
// of its ML-DSA-65 key. Surrounding whitespace is ignored, the string
// is split at its last `.`, and the fingerprint is the base64 of
// exactly 32 bytes, padded. The public key comes back in the form Core
// stores (base64 spki der). Whether its bytes are a point of the curve
// only Core checks.
func ParseHybridPublicKey(key string) (HybridPublicKey, error) {
	key = strings.TrimSpace(key)
	publicKey, fingerprint, hybrid := key, "", false
	if i := strings.LastIndex(key, hybridSeparator); i >= 0 {
		publicKey, fingerprint, hybrid = key[:i], key[i+1:], true
	}
	public, err := parseEd25519PublicKey(publicKey)
	if err != nil {
		return HybridPublicKey{}, err
	}
	if hybrid {
		if err := CheckFingerprint(fingerprint); err != nil {
			return HybridPublicKey{}, err
		}
	}
	return HybridPublicKey{PublicKey: public, PostQuantum: fingerprint}, nil
}

// CheckFingerprint reports why fingerprint is not the fingerprint of an
// ML-DSA-65 key (mogh_pki::pq::PqFingerprint::parse): the base64 of 32
// bytes, FingerprintLen characters. Nil when it is one.
func CheckFingerprint(fingerprint string) error {
	raw, err := b64.DecodeString(fingerprint)
	if len(fingerprint) != FingerprintLen || err != nil || len(raw) != sha256.Size {
		return ErrFingerprint
	}
	return nil
}

// parseEd25519PublicKey reads an Ed25519 public key, base64 spki der or
// PEM (surrounding whitespace ignored), into the form Core stores.
func parseEd25519PublicKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	var der []byte
	if strings.HasPrefix(key, "-----BEGIN") {
		block, rest := pem.Decode([]byte(key))
		if block == nil || strings.TrimSpace(string(rest)) != "" {
			return "", errPublicKeyEncoding
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = b64.DecodeString(key); err != nil {
			return "", errPublicKeyEncoding
		}
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", errPublicKeyNotSpki
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", errPublicKeyAlgorithm
	}
	stored, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", errPublicKeyNotSpki
	}
	return b64.EncodeToString(stored), nil
}

// HybridPublicKeyOf is the registration string of the private key of a
// signing key (in a form CheckSigningKey takes): its public key with
// the fingerprint of its ML-DSA-65 key, what the mogh_pki key cli
// prints for it. Registered so, the key is enrolled for post-quantum
// signatures from the start. No error repeats any of the key.
func HybridPublicKeyOf(privateKey string) (HybridPublicKey, error) {
	key, err := parsePrivateKey(privateKey)
	if err != nil {
		return HybridPublicKey{}, err
	}
	s, err := newSigner(key)
	if err != nil {
		return HybridPublicKey{}, err
	}
	return HybridPublicKey{PublicKey: s.publicKey, PostQuantum: s.fingerprint}, nil
}
