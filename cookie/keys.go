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
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// maxContextLength is the maximum length of the context which is used to bind signatures
	// to the cookie name and the name of the key. All supported algorithms share this limit.
	maxContextLength = 255
)

var errNoPrivateKey = fmt.Errorf("no private key loaded, this key can only be used to verify signatures")

// KeyConfig is the configuration of a key for any of the supported signature algorithms. If a
// private key is configured the public key is derived from it and any configured public key
// is ignored.
type KeyConfig struct {
	PrivKeyFile *string `yaml:"private-key"`
	PrivKeyData *string `yaml:"private-key-data"`
	PubKeyFile  *string `yaml:"public-key"`
	PubKeyData  *string `yaml:"public-key-data"`
}

// Ed25519Config is kept for compatibility, all algorithms use the same configuration.
type Ed25519Config = KeyConfig

func (conf *KeyConfig) check() error {
	if conf.PrivKeyData != nil && conf.PrivKeyFile != nil {
		return fmt.Errorf("'private-key' and 'private-key-data' are mutually exclusive")
	}
	if conf.PubKeyData != nil && conf.PubKeyFile != nil {
		return fmt.Errorf("'public-key' and 'public-key-data' are mutually exclusive")
	}
	return nil
}

func checkSignerVerifierConfig(context string, conf *KeyConfig) error {
	if context == "" {
		return fmt.Errorf("context must not be empty")
	}
	if len(context) > maxContextLength {
		return fmt.Errorf("context must not be longer than %d bytes, use a shorter cookie or key name", maxContextLength)
	}
	return conf.check()
}

func loadFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck

	return io.ReadAll(f)
}

// loadPEMBlock returns the content of the PEM block of the given type from the file or the
// inline data. It returns nil without error if neither the file nor the data is set.
func loadPEMBlock(file, data *string, blockType string) ([]byte, error) {
	var keyPem []byte
	if data != nil {
		keyPem = []byte(*data)
	}
	if file != nil {
		var err error
		if keyPem, err = loadFile(*file); err != nil {
			return nil, err
		}
	}
	if keyPem == nil {
		return nil, nil
	}

	pemBlock, _ := pem.Decode(keyPem)
	if pemBlock == nil || pemBlock.Type != blockType {
		return nil, fmt.Errorf("no valid PEM encoded block found")
	}
	return pemBlock.Bytes, nil
}

// loadPrivateKeyDER returns the DER encoded PKCS#8 private key or nil if no private key is configured.
func loadPrivateKeyDER(conf *KeyConfig) ([]byte, error) {
	return loadPEMBlock(conf.PrivKeyFile, conf.PrivKeyData, "PRIVATE KEY")
}

// loadPublicKeyDER returns the DER encoded PKIX public key.
func loadPublicKeyDER(conf *KeyConfig) ([]byte, error) {
	der, err := loadPEMBlock(conf.PubKeyFile, conf.PubKeyData, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	if der == nil {
		return nil, fmt.Errorf("no keys found")
	}
	return der, nil
}

// Algorithms returns the names of the supported signature algorithms as used in the
// configuration of the keys.
func Algorithms() (names []string) {
	for _, a := range (&SignerVerifierConfig{}).algorithms() {
		names = append(names, a.option)
	}
	return
}

// GenerateKey generates a new key for the given algorithm, see Algorithms(), and returns
// the PEM encoded private and public key.
func GenerateKey(algorithm string) (privPem, pubPem []byte, err error) {
	for _, a := range (&SignerVerifierConfig{}).algorithms() {
		if a.option != algorithm {
			continue
		}
		var privDER, pubDER []byte
		if privDER, pubDER, err = a.generateFunc(); err != nil {
			return
		}
		privPem = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
		pubPem = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
		return
	}
	err = fmt.Errorf("unknown algorithm '%s', supported algorithms are: %s", algorithm, strings.Join(Algorithms(), ", "))
	return
}
