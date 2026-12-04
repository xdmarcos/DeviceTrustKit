package appattest

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// authData layout (WebAuthn authenticator data, as App Attest uses it):
//
//	rpIdHash      32 bytes  SHA-256 of the App ID (team ID + "." + bundle ID)
//	flags          1 byte   0x40 AT: attested credential data present, 0x80 ED: extensions present
//	counter        4 bytes  big-endian sign count, 0 in an attestation
//	aaguid        16 bytes  "appattestdevelop" or "appattest" + 7 zero bytes
//	credIdLen      2 bytes
//	credentialId   credIdLen bytes (the key ID)
//	publicKey      CBOR COSE_Key
//	extensions     CBOR map, only if ED is set
//
// The extensions map is not in Apple's validation steps but appears on iOS 27.2.1
// (docs/signal-dumps/iphone16-ios27-app-attest.json); iOS 26.7.3 does not send it.
type authData struct {
	RPIDHash     []byte
	Flags        byte
	Counter      uint32
	AAGUID       []byte
	CredentialID []byte
	PublicKey    map[any]any
	Extensions   map[any]any // nil when ED is clear
}

const (
	flagAttestedCredentialData = 0x40
	flagExtensionData          = 0x80
)

var errAuthData = errors.New("authData")

func parseAuthData(b []byte) (*authData, error) {
	const fixed = 32 + 1 + 4 + 16 + 2
	if len(b) < fixed {
		return nil, fmt.Errorf("%w: %d bytes is too short", errAuthData, len(b))
	}
	a := &authData{
		RPIDHash: b[0:32],
		Flags:    b[32],
		Counter:  binary.BigEndian.Uint32(b[33:37]),
	}
	if a.Flags&flagAttestedCredentialData == 0 {
		return nil, fmt.Errorf("%w: no attested credential data (flags %#02x)", errAuthData, a.Flags)
	}
	a.AAGUID = b[37:53]
	credLen := int(binary.BigEndian.Uint16(b[53:55]))
	i := 55
	if credLen > len(b)-i {
		return nil, fmt.Errorf("%w: credential ID length %d overruns the data", errAuthData, credLen)
	}
	a.CredentialID = b[i : i+credLen]
	i += credLen

	key, used, err := decodeCBOR(b[i:])
	if err != nil {
		return nil, fmt.Errorf("%w: public key: %v", errAuthData, err)
	}
	var ok bool
	if a.PublicKey, ok = key.(map[any]any); !ok {
		return nil, fmt.Errorf("%w: public key is not a COSE map", errAuthData)
	}
	i += used

	if a.Flags&flagExtensionData != 0 {
		ext, used, err := decodeCBOR(b[i:])
		if err != nil {
			return nil, fmt.Errorf("%w: extensions: %v", errAuthData, err)
		}
		if a.Extensions, ok = ext.(map[any]any); !ok {
			return nil, fmt.Errorf("%w: extensions are not a map", errAuthData)
		}
		i += used
	}
	if i != len(b) {
		return nil, fmt.Errorf("%w: %d unexpected trailing bytes", errAuthData, len(b)-i)
	}
	return a, nil
}

// coseP256Point returns the uncompressed point 0x04||x||y of an EC2 P-256 COSE key.
func coseP256Point(k map[any]any) ([]byte, error) {
	kty, _ := k[int64(1)].(int64)
	crv, _ := k[int64(-1)].(int64)
	x, _ := k[int64(-2)].([]byte)
	y, _ := k[int64(-3)].([]byte)
	if kty != 2 || crv != 1 || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("%w: public key is not an EC2 P-256 COSE key", errAuthData)
	}
	return append(append([]byte{0x04}, x...), y...), nil
}
