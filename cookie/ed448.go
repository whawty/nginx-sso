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
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
)

// oidEd448 is the object identifier of Ed448 keys (RFC 8410)
var oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

// ed448PKCS8 is the PKCS#8 structure of private keys (RFC 5208 and RFC 5958). The optional
// attributes and public key of version 2 are ignored, the public key is derived from the seed.
type ed448PKCS8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// ed448PKIX is the SubjectPublicKeyInfo structure of public keys (RFC 5280)
type ed448PKIX struct {
	Algo      pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// crypto/x509 does not support Ed448, so the keys get parsed here.
func parseEd448PKCS8PrivateKey(der []byte) (ed448.PrivateKey, error) {
	var key ed448PKCS8
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %v", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse private key: trailing data")
	}
	if key.Version != 0 && key.Version != 1 {
		return nil, fmt.Errorf("failed to parse private key: unsupported version %d", key.Version)
	}
	if !key.Algo.Algorithm.Equal(oidEd448) {
		return nil, fmt.Errorf("key is not a valid Ed448 private key")
	}
	if len(key.Algo.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("invalid Ed448 private key parameters")
	}

	// the private key is the seed wrapped into another OCTET STRING (RFC 8410)
	var seed []byte
	rest, err = asn1.Unmarshal(key.PrivateKey, &seed)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Ed448 private key: %v", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse Ed448 private key: trailing data")
	}
	if len(seed) != ed448.SeedSize {
		return nil, fmt.Errorf("invalid Ed448 private key length: %d", len(seed))
	}
	return ed448.NewKeyFromSeed(seed), nil
}

func parseEd448PKIXPublicKey(der []byte) (ed448.PublicKey, error) {
	var key ed448PKIX
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %v", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse public key: trailing data")
	}
	if !key.Algo.Algorithm.Equal(oidEd448) {
		return nil, fmt.Errorf("key is not a valid Ed448 public key")
	}
	if len(key.Algo.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("invalid Ed448 public key parameters")
	}
	if key.PublicKey.BitLength != 8*ed448.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed448 public key length: %d bits", key.PublicKey.BitLength)
	}
	return ed448.PublicKey(key.PublicKey.Bytes), nil
}

func marshalEd448PKCS8PrivateKey(priv ed448.PrivateKey) ([]byte, error) {
	seed, err := asn1.Marshal(priv.Seed())
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ed448PKCS8{
		Version:    0,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidEd448},
		PrivateKey: seed,
	})
}

func marshalEd448PKIXPublicKey(pub ed448.PublicKey) ([]byte, error) {
	return asn1.Marshal(ed448PKIX{
		Algo:      pkix.AlgorithmIdentifier{Algorithm: oidEd448},
		PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)},
	})
}

// Ed448SignerVerifier signs using pure Ed448 (RFC 8032) as implemented by
// github.com/cloudflare/circl.
type Ed448SignerVerifier struct {
	context string
	priv    ed448.PrivateKey
	pub     ed448.PublicKey
}

func loadEd448PublicKey(conf *KeyConfig) (ed448.PublicKey, error) {
	der, err := loadPublicKeyDER(conf)
	if err != nil {
		return nil, err
	}
	return parseEd448PKIXPublicKey(der)
}

func loadEd448Keys(conf *KeyConfig) (ed448.PrivateKey, ed448.PublicKey, error) {
	der, err := loadPrivateKeyDER(conf)
	if err != nil {
		return nil, nil, err
	}
	if der == nil {
		pub, err := loadEd448PublicKey(conf)
		return nil, pub, err
	}

	priv, err := parseEd448PKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.Public().(ed448.PublicKey), nil
}

func NewEd448SignerVerifier(context string, conf *KeyConfig) (*Ed448SignerVerifier, error) {
	if err := checkSignerVerifierConfig(context, conf); err != nil {
		return nil, err
	}

	priv, pub, err := loadEd448Keys(conf)
	if err != nil {
		return nil, err
	}
	return &Ed448SignerVerifier{context: context, priv: priv, pub: pub}, nil
}

func (s Ed448SignerVerifier) Algo() string {
	return "Ed448"
}

func (s Ed448SignerVerifier) CanSign() bool {
	return s.priv != nil
}

func (s Ed448SignerVerifier) Sign(payload []byte) ([]byte, error) {
	if s.priv == nil {
		return nil, errNoPrivateKey
	}
	// the context is at most 255 bytes long (see checkSignerVerifierConfig), otherwise this would panic
	return ed448.Sign(s.priv, payload, s.context), nil
}

func (s Ed448SignerVerifier) Verify(payload, signature []byte) error {
	if !ed448.Verify(s.pub, payload, signature, s.context) {
		return fmt.Errorf("invalid signature")
	}
	return nil
}

func generateEd448Key() (privDER, pubDER []byte, err error) {
	var pub ed448.PublicKey
	var priv ed448.PrivateKey
	if pub, priv, err = ed448.GenerateKey(rand.Reader); err != nil {
		return
	}
	if privDER, err = marshalEd448PKCS8PrivateKey(priv); err != nil {
		return
	}
	pubDER, err = marshalEd448PKIXPublicKey(pub)
	return
}
