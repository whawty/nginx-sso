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
