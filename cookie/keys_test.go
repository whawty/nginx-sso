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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSignerVerifierConfig(t *testing.T) {
	keyFilePath := "/path/to/key.pem"
	conf := &KeyConfig{PubKeyData: &testPubKeyEd25519Pem}

	if err := checkSignerVerifierConfig("", conf); err == nil {
		t.Fatal("empty context should be rejected")
	}
	if err := checkSignerVerifierConfig(strings.Repeat("a", maxContextLength), conf); err != nil {
		t.Fatal("unexpected error:", err)
	}
	if err := checkSignerVerifierConfig(strings.Repeat("a", maxContextLength+1), conf); err == nil {
		t.Fatal("context longer than the maximum should be rejected")
	}

	conf = &KeyConfig{PrivKeyData: &testPrivKeyEd25519Pem, PrivKeyFile: &keyFilePath}
	err := checkSignerVerifierConfig(testContext, conf)
	if err == nil || !strings.Contains(err.Error(), "'private-key' and 'private-key-data'") {
		t.Fatalf("expected an error about private-key and private-key-data, got: %v", err)
	}
	conf = &KeyConfig{PubKeyData: &testPubKeyEd25519Pem, PubKeyFile: &keyFilePath}
	err = checkSignerVerifierConfig(testContext, conf)
	if err == nil || !strings.Contains(err.Error(), "'public-key' and 'public-key-data'") {
		t.Fatalf("expected an error about public-key and public-key-data, got: %v", err)
	}
}

func TestLoadPEMBlock(t *testing.T) {
	der, err := loadPEMBlock(nil, nil, "PUBLIC KEY")
	if err != nil || der != nil {
		t.Fatalf("loading from empty config should return nothing, got: %v, %v", der, err)
	}

	_, err = loadPEMBlock(nil, &testPrivKeyEd25519Pem, "PUBLIC KEY")
	if err == nil {
		t.Fatal("loading a PEM block of the wrong type should fail")
	}

	fromData, err := loadPEMBlock(nil, &testPubKeyEd25519Pem, "PUBLIC KEY")
	if err != nil {
		t.Fatal("unexpected error:", err)
	}

	keyFilePath := filepath.Join(t.TempDir(), "key.pem")
	if err = os.WriteFile(keyFilePath, []byte(testPubKeyEd25519Pem), 0600); err != nil {
		t.Fatal("unexpected error:", err)
	}
	fromFile, err := loadPEMBlock(&keyFilePath, nil, "PUBLIC KEY")
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(fromData, fromFile) {
		t.Fatal("loading the same key from data and file should return the same result")
	}
}

type signerVerifierTestVectors struct {
	newFunc        func(context string, conf *KeyConfig) (SignerVerifier, error)
	privKeyPem     string
	pubKeyPem      string
	invalidPrivPem []string
	invalidPubPem  []string
	// a signature of testMessage made with the context testContext by some other implementation
	signature []byte
}

// testSignerVerifier runs the tests which are the same for all signature algorithms
func testSignerVerifier(t *testing.T, v signerVerifierTestVectors) {
	if _, err := v.newFunc(testContext, &KeyConfig{}); err == nil {
		t.Fatal("initializing Signer/Verifier from empty config should fail")
	}
	for _, vector := range append([]string{testNoPemBlocks, testInvalidPubB64Pem, testInvalidPubKeyPem}, v.invalidPubPem...) {
		if _, err := v.newFunc(testContext, &KeyConfig{PubKeyData: &vector}); err == nil {
			t.Fatalf("loading public key from invalid key config should fail: %s", vector)
		}
	}
	for _, vector := range append([]string{testNoPemBlocks, testInvalidPrivB64Pem, testInvalidPrivKeyPem}, v.invalidPrivPem...) {
		if _, err := v.newFunc(testContext, &KeyConfig{PrivKeyData: &vector}); err == nil {
			t.Fatalf("loading private key from invalid key config should fail: %s", vector)
		}
	}

	verifier, err := v.newFunc(testContext, &KeyConfig{PubKeyData: &v.pubKeyPem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if verifier.CanSign() {
		t.Fatal("initializing Signer/Verifier with Public-Key should not allow signing")
	}
	if _, err = verifier.Sign(testMessage); err == nil {
		t.Fatal("trying to sign using a Signer/Verifier with Public-Key should return an error")
	}

	signer, err := v.newFunc(testContext, &KeyConfig{PrivKeyData: &v.privKeyPem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !signer.CanSign() {
		t.Fatal("initializing Signer/Verifier with Private-Key should allow signing")
	}
	if signer.Algo() != verifier.Algo() {
		t.Fatalf("signer and verifier report different algorithms: %s != %s", signer.Algo(), verifier.Algo())
	}

	otherContext, err := v.newFunc(testContext+"-other", &KeyConfig{PubKeyData: &v.pubKeyPem})
	if err != nil {
		t.Fatal("unexpected error:", err)
	}

	signatures := [][]byte{v.signature}
	sig, err := signer.Sign(testMessage)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	signatures = append(signatures, sig)

	for _, sig := range signatures {
		for _, s := range []SignerVerifier{signer, verifier} {
			if err = s.Verify(testMessage, sig); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if err = s.Verify([]byte("some other message"), sig); err == nil {
				t.Fatal("verifing the wrong message must fail")
			}
			if err = s.Verify(testMessage, []byte("this is not a signature")); err == nil {
				t.Fatal("verifing the wrong signature must fail")
			}
			if err = s.Verify(testMessage, sig[:len(sig)-1]); err == nil {
				t.Fatal("verifing a truncated signature must fail")
			}
			if err = s.Verify(testMessage, nil); err == nil {
				t.Fatal("verifing an empty signature must fail")
			}
		}
		if err = otherContext.Verify(testMessage, sig); err == nil {
			t.Fatal("verifing a signature made for another context must fail")
		}
	}
}

func TestGenerateKey(t *testing.T) {
	if _, _, err := GenerateKey("rsa"); err == nil {
		t.Fatal("generating a key for an unknown algorithm should fail")
	}

	algorithms := Algorithms()
	if len(algorithms) != len((&SignerVerifierConfig{}).algorithms()) {
		t.Fatalf("Algorithms() returned the wrong number of algorithms: %v", algorithms)
	}
	for _, algorithm := range algorithms {
		privPem, pubPem, err := GenerateKey(algorithm)
		if err != nil {
			t.Fatalf("generating %s key failed: %v", algorithm, err)
		}
		priv := string(privPem)
		pub := string(pubPem)

		var signer, verifier SignerVerifier
		for _, a := range (&SignerVerifierConfig{}).algorithms() {
			if a.option != algorithm {
				continue
			}
			if signer, err = a.newFunc(testContext, &KeyConfig{PrivKeyData: &priv}); err != nil {
				t.Fatalf("loading generated %s private key failed: %v", algorithm, err)
			}
			if verifier, err = a.newFunc(testContext, &KeyConfig{PubKeyData: &pub}); err != nil {
				t.Fatalf("loading generated %s public key failed: %v", algorithm, err)
			}
		}
		sig, err := signer.Sign(testMessage)
		if err != nil {
			t.Fatal("unexpected error:", err)
		}
		if err = verifier.Verify(testMessage, sig); err != nil {
			t.Fatalf("generated %s public key does not match private key: %v", algorithm, err)
		}
	}
}
