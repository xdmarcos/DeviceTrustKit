// Package appattest verifies Apple App Attest attestation objects on the server, following
// Apple's "Validating apps that connect to your server" steps, with the standard library only.
//
// An attestation is only evidence once a server has checked it: the client can send any bytes.
package appattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Apple App Attestation Root CA, from
// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
// SHA-256 fingerprint 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
//
//go:embed apple_app_attestation_root_ca.pem
var appleRootPEM []byte

// Environment is the App Attest environment the key was created in.
type Environment string

const (
	Development Environment = "development" // AAGUID "appattestdevelop"
	Production  Environment = "production"  // AAGUID "appattest" + 7 zero bytes
)

// Options for Verify.
type Options struct {
	AppID       string      // team ID + "." + bundle ID, e.g. "ABCDE12345.com.example.app"
	Environment Environment // the environment the app's entitlement asks for
	// Time to check the certificate chain at. Zero means now. Leaf certificates are valid
	// for about three days, so tests replaying a capture pass the capture time.
	Time time.Time
}

// Result is what a server keeps after a successful attestation: the key ID and public key
// to check later assertions, and the counter they must increase from.
type Result struct {
	KeyID       []byte
	PublicKey   *ecdsa.PublicKey
	Counter     uint32
	Environment Environment
	// OSVersion as signed by Apple in the leaf certificate. Undocumented field, read from
	// observed attestations; empty if absent. Compare with what the client reports.
	OSVersion string
	// Extensions in authData (seen on iOS 27.2.1), nil if none. Reported, not interpreted.
	Extensions map[any]any
}

// One error per check, so callers and tests can tell which one failed (errors.Is).
var (
	ErrFormat        = errors.New("not an apple-appattest attestation object")
	ErrCertChain     = errors.New("certificate chain does not verify to the Apple App Attestation root")
	ErrNonce         = errors.New("nonce does not match authData and challenge")
	ErrKeyID         = errors.New("key ID is not the SHA-256 of the attested public key")
	ErrAppID         = errors.New("RP ID hash does not match the App ID")
	ErrCounter       = errors.New("counter is not 0")
	ErrEnvironment   = errors.New("AAGUID does not match the expected environment")
	ErrCredentialID  = errors.New("credential ID does not match the key ID")
	ErrPublicKeyPair = errors.New("authData public key does not match the leaf certificate")
)

var (
	oidNonce     = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	oidOSInfo    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 7}
	aaguidDevel  = []byte("appattestdevelop")
	aaguidProd   = append([]byte("appattest"), make([]byte, 7)...)
	osVersionTag = 1400 // observed: [1400] OCTET STRING "26.7.3" / "27.2.1"
)

// Verify checks an attestation object for keyID (the base64-decoded key ID from
// generateKey) against the one-time challenge the server issued for it.
func Verify(attestationObject, challenge, keyID []byte, opts Options) (*Result, error) {
	obj, err := parseAttestationObject(attestationObject)
	if err != nil {
		return nil, err
	}
	return obj.verify(challenge, keyID, opts)
}

type attestationObject struct {
	x5c      [][]byte
	authData []byte
}

func parseAttestationObject(b []byte) (*attestationObject, error) {
	v, used, err := decodeCBOR(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if used != len(b) {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrFormat, len(b)-used)
	}
	top, _ := v.(map[any]any)
	stmt, _ := top["attStmt"].(map[any]any)
	certs, _ := stmt["x5c"].([]any)
	authData, _ := top["authData"].([]byte)
	if top["fmt"] != "apple-appattest" || len(certs) < 2 || authData == nil {
		return nil, ErrFormat
	}
	obj := &attestationObject{authData: authData}
	for _, c := range certs {
		der, ok := c.([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: x5c entry is not bytes", ErrFormat)
		}
		obj.x5c = append(obj.x5c, der)
	}
	return obj, nil
}

func (o *attestationObject) verify(challenge, keyID []byte, opts Options) (*Result, error) {
	// 1. The leaf and intermediate certificates chain to Apple's App Attest root.
	leaf, err := verifyChain(o.x5c, opts.Time)
	if err != nil {
		return nil, err
	}

	// 2-4. nonce = SHA256(authData || SHA256(challenge)) must equal the leaf's nonce
	// extension. This binds the authData and the server's challenge to Apple's signature.
	clientDataHash := sha256.Sum256(challenge)
	nonce := sha256.Sum256(append(append([]byte(nil), o.authData...), clientDataHash[:]...))
	certNonce, err := extensionNonce(leaf)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(nonce[:], certNonce) {
		return nil, ErrNonce
	}

	// 5. The key ID is the SHA-256 of the leaf's public key (uncompressed point).
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: leaf key is not ECDSA", ErrKeyID)
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyID, err)
	}
	point := ecdhPub.Bytes()
	if h := sha256.Sum256(point); !bytes.Equal(h[:], keyID) {
		return nil, ErrKeyID
	}

	ad, err := parseAuthData(o.authData)
	if err != nil {
		return nil, err
	}

	// 6. The RP ID hash is the SHA-256 of our App ID: the key belongs to our app.
	if h := sha256.Sum256([]byte(opts.AppID)); !bytes.Equal(h[:], ad.RPIDHash) {
		return nil, ErrAppID
	}
	// 7. A fresh attestation has counter 0.
	if ad.Counter != 0 {
		return nil, ErrCounter
	}
	// 8. The AAGUID says which environment the key was attested in.
	want := aaguidProd
	if opts.Environment == Development {
		want = aaguidDevel
	}
	if !bytes.Equal(ad.AAGUID, want) {
		return nil, ErrEnvironment
	}
	// 9. The credential ID is the key ID.
	if !bytes.Equal(ad.CredentialID, keyID) {
		return nil, ErrCredentialID
	}
	// Extra check, not in Apple's list: the COSE key in authData is the leaf's key.
	cosePoint, err := coseP256Point(ad.PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cosePoint, point) {
		return nil, ErrPublicKeyPair
	}

	env := Production
	if opts.Environment == Development {
		env = Development
	}
	return &Result{
		KeyID:       keyID,
		PublicKey:   pub,
		Counter:     ad.Counter,
		Environment: env,
		OSVersion:   osVersion(leaf),
		Extensions:  ad.Extensions,
	}, nil
}

func verifyChain(x5c [][]byte, at time.Time) (*x509.Certificate, error) {
	block, _ := pem.Decode(appleRootPEM)
	if block == nil {
		return nil, fmt.Errorf("%w: embedded root is not PEM", ErrCertChain)
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: embedded root: %v", ErrCertChain, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)

	leaf, err := x509.ParseCertificate(x5c[0])
	if err != nil {
		return nil, fmt.Errorf("%w: leaf: %v", ErrCertChain, err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range x5c[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: intermediate: %v", ErrCertChain, err)
		}
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		// The leaf's extended key usage is Apple-specific (1.2.840.113635.100.4.24).
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCertChain, err)
	}
	return leaf, nil
}

// extensionNonce reads SEQUENCE { [1] EXPLICIT OCTET STRING nonce } from the leaf.
func extensionNonce(leaf *x509.Certificate) ([]byte, error) {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidNonce) {
			continue
		}
		var v struct {
			Nonce []byte `asn1:"explicit,tag:1"`
		}
		if _, err := asn1.Unmarshal(ext.Value, &v); err != nil {
			return nil, fmt.Errorf("%w: nonce extension: %v", ErrNonce, err)
		}
		return v.Nonce, nil
	}
	return nil, fmt.Errorf("%w: leaf has no nonce extension", ErrNonce)
}

// osVersion reads the OS version Apple puts in the leaf's 1.2.840.113635.100.8.7 extension.
// Best effort: the field is undocumented, so any parse problem returns "".
func osVersion(leaf *x509.Certificate) string {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidOSInfo) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			return ""
		}
		for rest := seq.Bytes; len(rest) > 0; {
			var field asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &field); err != nil {
				return ""
			}
			if field.Class == asn1.ClassContextSpecific && field.Tag == osVersionTag {
				var s []byte
				if _, err := asn1.Unmarshal(field.Bytes, &s); err == nil {
					return string(s)
				}
			}
		}
	}
	return ""
}
