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
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
)

var (
	// the key of the test vector '1 octet (with context)' of RFC 8032, section 7.4, the PEM
	// encoding has been checked with openssl
	testPrivKeyEd448Pem = `
-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOcTqsF01cAfGMvPbtISJkk1VKwj+DDU6DUofAKzaLEY6
++pnxejSh3xeO8OXplmUnvgCHpVOChInTg==
-----END PRIVATE KEY-----
`
	testPubKeyEd448Pem = `
-----BEGIN PUBLIC KEY-----
MEMwBQYDK2VxAzoAQ7oo9DDN/0Vq5TFUX37NCsg0pV2TWMA3K/oMbGeYwIZq6gHr
AHQoArhDjqTLghacI1FgYntMOpSA
-----END PUBLIC KEY-----
`
	// the same key as PKCS#8 version 2 which includes the public key (RFC 5958)
	testPrivKeyEd448V2Pem = `
-----BEGIN PRIVATE KEY-----
MIGDAgEBMAUGAytlcQQ7BDnE6rBdNXAHxjLz27SEiZJNVSsI/gw1Og1KHwCs2ixG
OvvqZ8Xo0od8XjvDl6ZZlJ74Ah6VTgoSJ06BOgBDuij0MM3/RWrlMVRffs0KyDSl
XZNYwDcr+gxsZ5jAhmrqAesAdCgCuEOOpMuCFpwjUWBie0w6lIA=
-----END PRIVATE KEY-----
`
	// generated with: openssl genpkey -algorithm ED448
	testPrivKeyEd448OpenSSLPem = `
-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOaxdtqWzbl9D5MC3aAHJtHJP9nO69LFrt78QgN1JyLsN
C5zoronT9mH/PWFcDGIgCl+U3O3iCllWWA==
-----END PRIVATE KEY-----
`
	testPubKeyEd448OpenSSLPem = `
-----BEGIN PUBLIC KEY-----
MEMwBQYDK2VxAzoAh7++RG3UA0mwZxXdCngKIcmO2IlTDEMuiVEl/KTl4IQyCngK
4xK4v0l/ivhog61GxlNYvKoQpi4A
-----END PUBLIC KEY-----
`
	// the private key with a seed which is one byte short
	testInvalidPrivKeyEd448Pem = `
-----BEGIN PRIVATE KEY-----
MEYCAQAwBQYDK2VxBDoEOMTqsF01cAfGMvPbtISJkk1VKwj+DDU6DUofAKzaLEY6
++pnxejSh3xeO8OXplmUnvgCHpVOChIn
-----END PRIVATE KEY-----
`

	testRFC8032Ed448PubKey = []byte{
		0x43, 0xba, 0x28, 0xf4, 0x30, 0xcd, 0xff, 0x45, 0x6a, 0xe5, 0x31, 0x54, 0x5f, 0x7e, 0xcd, 0x0a,
		0xc8, 0x34, 0xa5, 0x5d, 0x93, 0x58, 0xc0, 0x37, 0x2b, 0xfa, 0x0c, 0x6c, 0x67, 0x98, 0xc0, 0x86,
		0x6a, 0xea, 0x01, 0xeb, 0x00, 0x74, 0x28, 0x02, 0xb8, 0x43, 0x8e, 0xa4, 0xcb, 0x82, 0x16, 0x9c,
		0x23, 0x51, 0x60, 0x62, 0x7b, 0x4c, 0x3a, 0x94, 0x80}
	testRFC8032Ed448Message   = []byte{0x03}
	testRFC8032Ed448Signature = []byte{
		0xd4, 0xf8, 0xf6, 0x13, 0x17, 0x70, 0xdd, 0x46, 0xf4, 0x08, 0x67, 0xd6, 0xfd, 0x5d, 0x50, 0x55,
		0xde, 0x43, 0x54, 0x1f, 0x8c, 0x5e, 0x35, 0xab, 0xbc, 0xd0, 0x01, 0xb3, 0x2a, 0x89, 0xf7, 0xd2,
		0x15, 0x1f, 0x76, 0x47, 0xf1, 0x1d, 0x8c, 0xa2, 0xae, 0x27, 0x9f, 0xb8, 0x42, 0xd6, 0x07, 0x21,
		0x7f, 0xce, 0x6e, 0x04, 0x2f, 0x68, 0x15, 0xea, 0x00, 0x0c, 0x85, 0x74, 0x1d, 0xe5, 0xc8, 0xda,
		0x11, 0x44, 0xa6, 0xa1, 0xab, 0xa7, 0xf9, 0x6d, 0xe4, 0x25, 0x05, 0xd7, 0xa7, 0x29, 0x85, 0x24,
		0xfd, 0xa5, 0x38, 0xfc, 0xcb, 0xbb, 0x75, 0x4f, 0x57, 0x8c, 0x1c, 0xad, 0x10, 0xd5, 0x4d, 0x0d,
		0x54, 0x28, 0x40, 0x7e, 0x85, 0xdc, 0xbc, 0x98, 0xa4, 0x91, 0x55, 0xc1, 0x37, 0x64, 0xe6, 0x6c,
		0x3c, 0x00}

	// made with PyCryptodome: eddsa.new(<testPrivKeyEd448Pem>, 'rfc8032', context=b'foo').sign(b'hello, world')
	testSignatureEd448Base64 = "0iPGfpM4Y3KIIwvrKE7UhwBxDy7EuCLYcD8urRONCk5J8AcPhTbz96qa5B73YG7oyzA0HQvS5HsAInx4GAHEhN2YyA+4GmP4ERH9FmTsFYUHIGsMLgM4gKCcZCuAYN50R8Lzq89++lWvPehx7V9W4QUA"
)

func TestEd448SignerVerifier(t *testing.T) {
	signature, err := base64.StdEncoding.DecodeString(testSignatureEd448Base64)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}

	testSignerVerifier(t, signerVerifierTestVectors{
		newFunc: func(context string, conf *KeyConfig) (SignerVerifier, error) {
			return NewEd448SignerVerifier(context, conf)
		},
		privKeyPem: testPrivKeyEd448Pem,
		pubKeyPem:  testPubKeyEd448Pem,
		invalidPrivPem: []string{testInvalidPrivKeyEd448Pem, testPrivKeyEd25519Pem, testPrivKeyEcDSA224Pem,
			testPrivKeyECDSAP384Pem, testPrivKeyMLDSA44Pem, testPubKeyEd448Pem},
		invalidPubPem: []string{testPubKeyEd25519Pem, testPubKeyEcDSA224Pem, testPubKeyECDSAP384Pem,
			testPubKeyMLDSA44Pem, testPrivKeyEd448Pem},
		signature: signature,
	})

	// Ed448 signatures are deterministic
	s, err := NewEd448SignerVerifier(testContext, &KeyConfig{PrivKeyData: &testPrivKeyEd448Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	sig, err := s.Sign(testMessage)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(sig, signature) {
		t.Fatalf("signing test message failed: expected signature '%#v', got '%#v'", signature, sig)
	}
}

func TestEd448RFC8032(t *testing.T) {
	// the test vector uses "foo" as context as well
	s, err := NewEd448SignerVerifier("foo", &KeyConfig{PrivKeyData: &testPrivKeyEd448Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(s.pub, testRFC8032Ed448PubKey) {
		t.Fatalf("public key derived from private key is wrong: '%#v'", s.pub)
	}
	sig, err := s.Sign(testRFC8032Ed448Message)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(sig, testRFC8032Ed448Signature) {
		t.Fatalf("signing failed: expected signature '%#v', got '%#v'", testRFC8032Ed448Signature, sig)
	}

	v, err := NewEd448SignerVerifier("foo", &KeyConfig{PubKeyData: &testPubKeyEd448Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if err = v.Verify(testRFC8032Ed448Message, testRFC8032Ed448Signature); err != nil {
		t.Fatal("unexpected error:", err)
	}
}

func TestLoadEd448Keys(t *testing.T) {
	priv, pub, err := loadEd448Keys(&KeyConfig{PrivKeyData: &testPrivKeyEd448V2Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(pub, testRFC8032Ed448PubKey) || len(priv) != ed448.PrivateKeySize {
		t.Fatal("loading PKCS#8 version 2 private key returned the wrong key")
	}

	priv, _, err = loadEd448Keys(&KeyConfig{PrivKeyData: &testPrivKeyEd448OpenSSLPem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	pub, err = loadEd448PublicKey(&KeyConfig{PubKeyData: &testPubKeyEd448OpenSSLPem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !pub.Equal(priv.Public()) {
		t.Fatal("public key derived from openssl private key does not match the openssl public key")
	}
}

func TestMarshalEd448Keys(t *testing.T) {
	priv, pub, err := loadEd448Keys(&KeyConfig{PrivKeyData: &testPrivKeyEd448Pem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	privDER, err := marshalEd448PKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	expected, _ := loadPrivateKeyDER(&KeyConfig{PrivKeyData: &testPrivKeyEd448Pem})
	if !bytes.Equal(privDER, expected) {
		t.Fatalf("marshalling private key failed, expected: '%#v', got '%#v'", expected, privDER)
	}
	pubDER, err := marshalEd448PKIXPublicKey(pub)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	expected, _ = loadPublicKeyDER(&KeyConfig{PubKeyData: &testPubKeyEd448Pem})
	if !bytes.Equal(pubDER, expected) {
		t.Fatalf("marshalling public key failed, expected: '%#v', got '%#v'", expected, pubDER)
	}
}
