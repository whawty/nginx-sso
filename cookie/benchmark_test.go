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
	"time"

	"github.com/oklog/ulid/v2"
)

// The benchmarks run once for each signature algorithm, compare them with e.g.:
//
//	go test -run '^$' -bench . -benchmem -count 10 ./cookie/ | tee bench.txt
//	benchstat -col /algorithm bench.txt
//
// Besides the time they report the size of the signatures and the cookies.

type benchAlgorithm struct {
	option string
	signer SignerVerifier
	conf   SignerVerifierConfig
}

// benchAlgorithms returns a new key for each supported algorithm.
func benchAlgorithms(b *testing.B) (algorithms []benchAlgorithm) {
	b.Helper()
	for _, a := range (&SignerVerifierConfig{}).algorithms() {
		privPem, _, err := GenerateKey(a.option)
		if err != nil {
			b.Fatalf("generating %s key failed: %v", a.option, err)
		}
		priv := string(privPem)
		signer, err := a.newFunc(testContext, &KeyConfig{PrivKeyData: &priv})
		if err != nil {
			b.Fatalf("loading %s key failed: %v", a.option, err)
		}

		// the configuration for a store with this key
		conf := SignerVerifierConfig{Name: "bench"}
		switch a.option {
		case "ed25519":
			conf.Ed25519 = &KeyConfig{PrivKeyData: &priv}
		case "ed448":
			conf.Ed448 = &KeyConfig{PrivKeyData: &priv}
		case "ecdsa-p384":
			conf.ECDSAP384 = &KeyConfig{PrivKeyData: &priv}
		case "ml-dsa-44":
			conf.MLDSA44 = &KeyConfig{PrivKeyData: &priv}
		default:
			b.Fatalf("no store configuration for algorithm %s, please add it to benchAlgorithms", a.option)
		}
		algorithms = append(algorithms, benchAlgorithm{option: a.option, signer: signer, conf: conf})
	}
	return
}

// benchPayload returns the payload of a typical session cookie.
func benchPayload(b *testing.B) []byte {
	b.Helper()
	v, err := MakeValue(ulid.Make(), SessionBase{Username: "alice", Expires: time.Now().Add(DefaultExpire).Unix()})
	if err != nil {
		b.Fatal(err)
	}
	return v.payload
}

func benchStore(b *testing.B, key SignerVerifierConfig) *Store {
	b.Helper()
	conf := &Config{Keys: []SignerVerifierConfig{key}}
	conf.Backend = StoreBackendConfig{InMemory: &InMemoryBackendConfig{}}
	st, err := NewStore(conf, nil, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	return st
}

// BenchmarkSign signs the payload of a session cookie.
func BenchmarkSign(b *testing.B) {
	payload := benchPayload(b)
	for _, a := range benchAlgorithms(b) {
		b.Run("algorithm="+a.option, func(b *testing.B) {
			var sig []byte
			var err error
			for b.Loop() {
				if sig, err = a.signer.Sign(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(sig)), "sig-bytes")
		})
	}
}

// BenchmarkVerify verifies a valid signature.
func BenchmarkVerify(b *testing.B) {
	payload := benchPayload(b)
	for _, a := range benchAlgorithms(b) {
		b.Run("algorithm="+a.option, func(b *testing.B) {
			sig, err := a.signer.Sign(payload)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if err = a.signer.Verify(payload, sig); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkVerifyInvalid verifies a signature of the right size which is not
// valid. The store tries all keys until one matches, so this is what each key
// which is listed before the matching one costs if it uses the same algorithm.
// Keys of another algorithm reject the signature right away because of its size.
func BenchmarkVerifyInvalid(b *testing.B) {
	payload := benchPayload(b)
	for _, a := range benchAlgorithms(b) {
		b.Run("algorithm="+a.option, func(b *testing.B) {
			sig, err := a.signer.Sign(payload)
			if err != nil {
				b.Fatal(err)
			}
			sig[len(sig)/2] ^= 0x01
			for b.Loop() {
				if err = a.signer.Verify(payload, sig); err == nil {
					b.Fatal("verifying an invalid signature succeeded")
				}
			}
		})
	}
}

// BenchmarkStoreNew creates session cookies, as done for every login. This
// includes storing the session in the in-memory backend.
func BenchmarkStoreNew(b *testing.B) {
	for _, a := range benchAlgorithms(b) {
		b.Run("algorithm="+a.option, func(b *testing.B) {
			st := benchStore(b, a.conf)
			var value string
			var err error
			for b.Loop() {
				if value, _, err = st.New("alice", AgentInfo{}); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(value)), "cookie-bytes")
		})
	}
}

// BenchmarkStoreVerify verifies a session cookie, as done for every request
// nginx asks about. This includes decoding the cookie and checking whether
// the session has been revoked.
func BenchmarkStoreVerify(b *testing.B) {
	for _, a := range benchAlgorithms(b) {
		b.Run("algorithm="+a.option, func(b *testing.B) {
			st := benchStore(b, a.conf)
			value, _, err := st.New("alice", AgentInfo{})
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if _, err = st.Verify(value); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(value)), "cookie-bytes")
		})
	}
}
