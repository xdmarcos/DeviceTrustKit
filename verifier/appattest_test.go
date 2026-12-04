package appattest

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// Fixtures are the DemoApp's "Copy attestation" exports from real devices.
const appID = "BSYPP7R75C.dev.xdmgz.devicetrustkit.demo"

// The leaf certificates are valid for about three days from 2026-12-03 14:2x UTC.
var captured = time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

type fixture struct {
	name                       string
	attestation, challenge, id []byte
	osVersion                  string
	hasExtensions              bool
}

func loadFixture(t *testing.T, file, osVersion string, hasExtensions bool) fixture {
	t.Helper()
	raw, err := os.ReadFile("../docs/signal-dumps/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var export struct {
		AttestationObjectBase64, ChallengeBase64, KeyID string
	}
	if err := json.Unmarshal(raw, &export); err != nil {
		t.Fatal(err)
	}
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return fixture{file, dec(export.AttestationObjectBase64), dec(export.ChallengeBase64), dec(export.KeyID), osVersion, hasExtensions}
}

func fixtures(t *testing.T) []fixture {
	return []fixture{
		loadFixture(t, "iphone11-ios26-app-attest.json", "26.7.3", false),
		loadFixture(t, "iphone16-ios27-app-attest.json", "27.2.1", true),
	}
}

var devOpts = Options{AppID: appID, Environment: Development, Time: captured}

func TestVerifyDeviceAttestations(t *testing.T) {
	for _, f := range fixtures(t) {
		t.Run(f.name, func(t *testing.T) {
			res, err := Verify(f.attestation, f.challenge, f.id, devOpts)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if res.Environment != Development || res.Counter != 0 {
				t.Errorf("environment %q counter %d", res.Environment, res.Counter)
			}
			if res.OSVersion != f.osVersion {
				t.Errorf("OSVersion = %q, want %q", res.OSVersion, f.osVersion)
			}
			if (res.Extensions != nil) != f.hasExtensions {
				t.Errorf("extensions = %v, want present=%v", res.Extensions, f.hasExtensions)
			}
		})
	}
}

func TestIOS27Extensions(t *testing.T) {
	f := fixtures(t)[1]
	res, err := Verify(f.attestation, f.challenge, f.id, devOpts)
	if err != nil {
		t.Fatal(err)
	}
	if v := res.Extensions["apple_bundle_version_01"]; v != "1" {
		t.Errorf("apple_bundle_version_01 = %v", v)
	}
	if _, ok := res.Extensions["apple_validation_category_01"]; !ok {
		t.Error("apple_validation_category_01 missing")
	}
}

func TestRejects(t *testing.T) {
	f := fixtures(t)[1]
	otherKeyID := fixtures(t)[0].id
	cases := []struct {
		name                       string
		attestation, challenge, id []byte
		opts                       Options
		want                       error
	}{
		{"replayed with another challenge", f.attestation, []byte("another challenge"), f.id, devOpts, ErrNonce},
		{"another app", f.attestation, f.challenge, f.id, Options{AppID: "BSYPP7R75C.com.attacker.app", Environment: Development, Time: captured}, ErrAppID},
		{"production expected", f.attestation, f.challenge, f.id, Options{AppID: appID, Environment: Production, Time: captured}, ErrEnvironment},
		{"key ID of another key", f.attestation, f.challenge, otherKeyID, devOpts, ErrKeyID},
		{"leaf expired", f.attestation, f.challenge, f.id, Options{AppID: appID, Environment: Development, Time: captured.AddDate(0, 0, 3)}, ErrCertChain},
		{"truncated", f.attestation[:len(f.attestation)-1], f.challenge, f.id, devOpts, ErrFormat},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(c.attestation, c.challenge, c.id, c.opts)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// Flipping one bit of authData (here the counter) must break the nonce: the client cannot
// edit authData after Apple signed it.
func TestRejectsTamperedAuthData(t *testing.T) {
	for _, f := range fixtures(t) {
		obj, err := parseAttestationObject(f.attestation)
		if err != nil {
			t.Fatal(err)
		}
		obj.authData = append([]byte(nil), obj.authData...)
		obj.authData[36] ^= 1
		if _, err := obj.verify(f.challenge, f.id, devOpts); !errors.Is(err, ErrNonce) {
			t.Errorf("%s: err = %v, want ErrNonce", f.name, err)
		}
	}
}

// A certificate chain from somewhere else (here: Apple's own intermediate used as the leaf)
// must not verify.
func TestRejectsForeignChain(t *testing.T) {
	f := fixtures(t)[0]
	obj, err := parseAttestationObject(f.attestation)
	if err != nil {
		t.Fatal(err)
	}
	obj.x5c = [][]byte{obj.x5c[1], obj.x5c[1]}
	if _, err := obj.verify(f.challenge, f.id, devOpts); err == nil {
		t.Fatal("verified a chain without the attested leaf")
	}
}

func TestParseAuthDataRejectsTrailingBytes(t *testing.T) {
	f := fixtures(t)[0]
	obj, err := parseAttestationObject(f.attestation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAuthData(append(obj.authData, 0x00)); !errors.Is(err, errAuthData) {
		t.Fatalf("err = %v, want errAuthData", err)
	}
}

func TestDecodeCBOR(t *testing.T) {
	// {"a": 1, -2: h'0102', 3: ["x", -1]}
	b := []byte{0xa3, 0x61, 'a', 0x01, 0x21, 0x42, 0x01, 0x02, 0x03, 0x82, 0x61, 'x', 0x20}
	v, n, err := decodeCBOR(b)
	if err != nil || n != len(b) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	m := v.(map[any]any)
	if m["a"] != int64(1) || string(m[int64(-2)].([]byte)) != "\x01\x02" || m[int64(3)].([]any)[1] != int64(-1) {
		t.Fatalf("decoded %v", m)
	}
	for _, bad := range [][]byte{{}, {0x5f}, {0x45, 1}, {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0xc1, 0x00}} {
		if _, _, err := decodeCBOR(bad); err == nil {
			t.Errorf("accepted % x", bad)
		}
	}
}
