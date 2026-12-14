package cmd

import (
	"encoding/base32"
	"encoding/base64"
	"strings"
)

// Test credentials are built at run time from their plaintext, so that no
// source literal has the shape of a real credential.

// rfc4226Secret returns the RFC 4226 Appendix D test secret,
// "12345678901234567890", in base32: GEZDGNBVGY3TQOJQ repeated twice.
func rfc4226Secret() string {
	return base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
}

// testJWT returns a compact JWT whose header, claims and signature are the
// unpadded base64url encodings of the given strings.
func testJWT(header, claims, signature string) string {
	enc := base64.RawURLEncoding
	return strings.Join([]string{
		enc.EncodeToString([]byte(header)),
		enc.EncodeToString([]byte(claims)),
		enc.EncodeToString([]byte(signature)),
	}, ".")
}

// testHS256JWT is an HS256 JWT with iss, sub and exp claims and the
// signature "signature"; only the claims are read.
func testHS256JWT() string {
	return testJWT(`{"alg":"HS256","typ":"JWT"}`,
		`{"iss":"xkms.example.com","sub":"alice","exp":4871512000}`,
		"signature")
}

// testPEM returns a PEM-armoured block of blockType around body, with no
// trailing newline. body is used as given, for callers where only the
// armour matters.
func testPEM(blockType, body string) string {
	return "-----BEGIN " + blockType + "-----\n" + body + "\n-----END " + blockType + "-----"
}
