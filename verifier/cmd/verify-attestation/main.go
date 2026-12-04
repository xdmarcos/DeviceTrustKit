// Command verify-attestation checks a DemoApp "Copy attestation" export.
//
//	pbpaste | go run ./cmd/verify-attestation -app-id TEAMID.bundle.id -env development
//	go run ./cmd/verify-attestation -app-id ... -at 2026-12-04T15:00:00Z export.json
//
// In production the server issues the challenge and keeps it; here it comes from the export.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	appattest "github.com/xdmarcos/DeviceTrustKit/verifier"
)

func main() {
	appID := flag.String("app-id", "", "team ID + \".\" + bundle ID (required)")
	env := flag.String("env", "development", "development or production")
	at := flag.String("at", "", "check the certificate chain at this RFC 3339 time instead of now")
	flag.Parse()
	if *appID == "" || flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}

	in := io.Reader(os.Stdin)
	if flag.NArg() == 1 {
		f, err := os.Open(flag.Arg(0))
		check(err)
		defer f.Close()
		in = f
	}
	var export struct {
		AttestationObjectBase64, ChallengeBase64, KeyID string
	}
	check(json.NewDecoder(in).Decode(&export))

	opts := appattest.Options{AppID: *appID, Environment: appattest.Environment(*env)}
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		check(err)
		opts.Time = t
	}
	res, err := appattest.Verify(decode(export.AttestationObjectBase64), decode(export.ChallengeBase64), decode(export.KeyID), opts)
	if err != nil {
		fmt.Println("REJECTED:", err)
		os.Exit(1)
	}
	fmt.Println("VERIFIED")
	fmt.Println("  key ID:      ", base64.StdEncoding.EncodeToString(res.KeyID))
	fmt.Println("  environment: ", res.Environment)
	fmt.Println("  counter:     ", res.Counter)
	fmt.Println("  OS (signed): ", res.OSVersion)
	if res.Extensions != nil {
		fmt.Printf("  extensions:   %v\n", res.Extensions)
	}
}

func decode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	check(err)
	return b
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
