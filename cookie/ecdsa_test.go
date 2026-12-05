//
// Copyright (c) 2026 whawty contributors (see AUTHORS file)
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// * Redistributions of source code must retain the above copyright notice, this
//   list of conditions and the following disclaimer.
//
// * Redistributions in binary form must reproduce the above copyright notice,
//   this list of conditions and the following disclaimer in the documentation
//   and/or other materials provided with the distribution.
//
// * Neither the name of whawty.nginx-sso nor the names of its
//   contributors may be used to endorse or promote products derived from
//   this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//

package cookie

import (
	"testing"
)

var (
	testPrivKeyECDSAP384Pem = `
-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCzgFni4wdcrxfdJLL5
89XAL/rUBrshaEtE0SQtJ0A9eTuaQqH1QVvuNm1tlwcKRm6hZANiAATa1PTfKWmQ
PmUYsEf8zyj5S4lHclzlGAa27/Ns+Mjp+/2WML3jsp7CGa9taByyY0Z8H4hvXmeu
8rqVvhqSW2c+c0ZspuzIJeCoLNeXkbKgdOnUsAbtUmPQulKiRWK3uWg=
-----END PRIVATE KEY-----
`
	testPubKeyECDSAP384Pem = `
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE2tT03ylpkD5lGLBH/M8o+UuJR3Jc5RgG
tu/zbPjI6fv9ljC947KewhmvbWgcsmNGfB+Ib15nrvK6lb4akltnPnNGbKbsyCXg
qCzXl5GyoHTp1LAG7VJj0LpSokVit7lo
-----END PUBLIC KEY-----
`
	testPrivKeyECDSAP256Pem = `
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvqtwrDd1MgxvUL1m
+W6sE3QeGPfHh+qSmpGIHzax6kShRANCAASBkcy8ITaA5KZmTLV8PPCkx1xFDxpm
zA///A6IkkbPjQd8CwdIll3nDN+KZaShVxl8pTo/h7qaIYp2mt9YrTFQ
-----END PRIVATE KEY-----
`
	testPubKeyECDSAP256Pem = `
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgZHMvCE2gOSmZky1fDzwpMdcRQ8a
ZswP//wOiJJGz40HfAsHSJZd5wzfimWkoVcZfKU6P4e6miGKdprfWK0xUA==
-----END PUBLIC KEY-----
`
	// made with: printf '\x03foohello, world' | openssl dgst -sha384 -sign <testPrivKeyECDSAP384Pem>
	testSignatureECDSAP384Bytes = []byte{
		0x30, 0x65, 0x02, 0x31, 0x00, 0xd9, 0xe4, 0x9d, 0x4a, 0x2a, 0x18, 0x97, 0xd0, 0x89, 0xe4, 0x0e,
		0x1e, 0x14, 0x9e, 0x96, 0x8b, 0x16, 0x8e, 0xe6, 0x78, 0x75, 0x16, 0x93, 0xdd, 0x5e, 0xc5, 0x1c,
		0x32, 0x02, 0xa2, 0x16, 0xd0, 0xcb, 0xf6, 0x01, 0x27, 0x3c, 0xb5, 0xd6, 0x95, 0x98, 0xea, 0x68,
		0xe6, 0xd6, 0x29, 0xd6, 0x8b, 0x02, 0x30, 0x7c, 0x17, 0x57, 0x47, 0x10, 0x3c, 0xd2, 0xeb, 0x75,
		0x5a, 0x39, 0x05, 0xb4, 0x54, 0x2c, 0x72, 0x64, 0x5c, 0xdd, 0xd3, 0x26, 0x84, 0x46, 0x51, 0xd7,
		0x0f, 0x39, 0xe0, 0x22, 0x92, 0x5f, 0xd6, 0xcd, 0x54, 0x7e, 0x6a, 0xae, 0xac, 0x59, 0xc3, 0xe3,
		0xcc, 0x17, 0x78, 0x35, 0xd3, 0x27, 0x92}
)

func TestECDSAP384SignerVerifier(t *testing.T) {
	testSignerVerifier(t, signerVerifierTestVectors{
		newFunc: func(context string, conf *KeyConfig) (SignerVerifier, error) {
			return NewECDSAP384SignerVerifier(context, conf)
		},
		privKeyPem:     testPrivKeyECDSAP384Pem,
		pubKeyPem:      testPubKeyECDSAP384Pem,
		invalidPrivPem: []string{testPrivKeyEcDSA224Pem, testPrivKeyECDSAP256Pem, testPrivKeyEd25519Pem, testPubKeyECDSAP384Pem},
		invalidPubPem:  []string{testPubKeyEcDSA224Pem, testPubKeyECDSAP256Pem, testPubKeyEd25519Pem, testPrivKeyECDSAP384Pem},
		signature:      testSignatureECDSAP384Bytes,
	})
}

func TestECDSAP384SignatureSize(t *testing.T) {
	s, err := NewECDSAP384SignerVerifier(testContext, &KeyConfig{PrivKeyData: &testPrivKeyECDSAP384Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	for range 100 {
		sig, err := s.Sign(testMessage)
		if err != nil {
			t.Fatal("unexpected error:", err)
		}
		if len(sig) > 104 {
			t.Fatalf("ECDSA P-384 signature is too long: %d bytes", len(sig))
		}
	}
}
