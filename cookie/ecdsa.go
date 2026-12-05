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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
)

// ECDSAP384SignerVerifier signs using ECDSA with the NIST curve P-384 and SHA-384.
//
// Unlike EdDSA and ML-DSA, ECDSA has no notion of a context. To bind the signatures to the
// context anyway, the hash which gets signed is SHA-384(len(context) || context || payload),
// with the length of the context as a single byte. The signatures are ASN.1 DER encoded.
type ECDSAP384SignerVerifier struct {
	context string
	priv    *ecdsa.PrivateKey
	pub     *ecdsa.PublicKey
}

func loadECDSAP384PublicKey(conf *KeyConfig) (*ecdsa.PublicKey, error) {
	der, err := loadPublicKeyDER(conf)
	if err != nil {
		return nil, err
	}
	keyParsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := keyParsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, fmt.Errorf("key is not a valid ECDSA P-384 public key")
	}
	return pub, nil
}

func loadECDSAP384Keys(conf *KeyConfig) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	der, err := loadPrivateKeyDER(conf)
	if err != nil {
		return nil, nil, err
	}
	if der == nil {
		pub, err := loadECDSAP384PublicKey(conf)
		return nil, pub, err
	}

	keyParsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	priv, ok := keyParsed.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P384() {
		return nil, nil, fmt.Errorf("key is not a valid ECDSA P-384 private key")
	}

	return priv, &priv.PublicKey, nil
}

func NewECDSAP384SignerVerifier(context string, conf *KeyConfig) (*ECDSAP384SignerVerifier, error) {
	if err := checkSignerVerifierConfig(context, conf); err != nil {
		return nil, err
	}

	priv, pub, err := loadECDSAP384Keys(conf)
	if err != nil {
		return nil, err
	}
	return &ECDSAP384SignerVerifier{context: context, priv: priv, pub: pub}, nil
}

func (s ECDSAP384SignerVerifier) hash(payload []byte) []byte {
	h := sha512.New384()
	h.Write([]byte{byte(len(s.context))})
	h.Write([]byte(s.context))
	h.Write(payload)
	return h.Sum(nil)
}

func (s ECDSAP384SignerVerifier) Algo() string {
	return "ECDSA P-384"
}

func (s ECDSAP384SignerVerifier) CanSign() bool {
	return s.priv != nil
}

func (s ECDSAP384SignerVerifier) Sign(payload []byte) ([]byte, error) {
	if s.priv == nil {
		return nil, errNoPrivateKey
	}
	return ecdsa.SignASN1(rand.Reader, s.priv, s.hash(payload))
}

func (s ECDSAP384SignerVerifier) Verify(payload, signature []byte) error {
	if !ecdsa.VerifyASN1(s.pub, s.hash(payload), signature) {
		return fmt.Errorf("invalid signature")
	}
	return nil
}

func generateECDSAP384Key() (privDER, pubDER []byte, err error) {
	var priv *ecdsa.PrivateKey
	if priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return
	}
	if privDER, err = x509.MarshalPKCS8PrivateKey(priv); err != nil {
		return
	}
	pubDER, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return
}
