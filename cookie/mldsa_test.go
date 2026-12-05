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
	"encoding/base64"
	"strings"
	"testing"
)

var (
	testPrivKeyMLDSA44Pem = `
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAILHVmGJdS+qCKyJASbIWXJ7YBCFtOQHy/gIz
sA6mgRVk
-----END PRIVATE KEY-----
`
	testPubKeyMLDSA44Pem = `
-----BEGIN PUBLIC KEY-----
MIIFMjALBglghkgBZQMEAxEDggUhADOnS2kjVL/fsZepOFvND7fsrwFGvQs6h3Oy
HKLHSGZK5WmO46DKLPi4+kii9DBvw789xXLsrhsq1MV3LTyRKfaB/liETbiSqa6J
GnjAO8sTDAiooL5Ad5uqlH2U1bDNxDQbLLClyRq7Jb/+k2LPxiCSdcIZnuFur1nw
GSLQ/ubvgnvBhRZskJYk65O0g/p0wbjdKTvZ5LlcyFrugPaQW8y6PbZchW1yETEU
+dFXuG25d2QHwpfbotAqFazPInVsnRenbo/bHjqS8ZikOzJ4j1l370XrSxwGgUTp
OyDlDMO2i1/u44n8YDmGE+463eOdSR2i/hZM1/jK3yjNut6bxfGEqX9u5LyqRs22
kKfyl1EaMSnYDmfXS/xsUQLnM6raLntmu6u9lOfJNv1SRnqvbJu2/NP9uzZY741E
kkDxP3IuFmqcQrmIz+uHkcd6rLaFR09PczJ0Kw6a+aIPkcR/wolrKDQXQxClmQ3V
fWirR7up36f8+7poyVziiOY15BTTz5CkgVuQ2PF38daEKRT7Qf0RGMnA3C3O5HdX
JypbyQVbL+JWtywT8V+F2Ppsh70CLF1BWg+PaeJUeljIqjNjjj0Bp+Xxmb61yazh
RNjfyHQL+vowZ4a0UpU8eHQGLDWgowV5RX9EaKie/ZiFJ8w4YXIxGFT+ehr2+4XG
ydK3YUjH2hly72CwFJgT9Ep0lc0Gza8j7m8w2igqr8NyW+LHXt1G5q/gGmvKpk/Y
9GB+rtR6qsHu6h+Laiipcl8m78pW1MRQoKCUIwbbpB8+zE1mzIVjlopugeZK1+Z9
naFEsW8u6SL9Z5Gqwgwdp4E1QX/1U7xQfiyuLOnqgIH/Ot8d4QyMFB4coPPMn8GX
6DQ+Z643lpc0h0YVP1DiXRLtYwLQUUvC8MhwAxJ3vneCmsG26716H0Gs7eqEKWN1
ekjbr8z3l0g1NW6EFw0tDo6RpF1dEPbZDtXETLOrIwh34AXFW/33jykbungliVZg
NQB7yz5XrPVtIOD8610iS61Bdq2ze8BC7BmKNo1lSuv8iPbaKCXjZ2ZkKbvH7/7s
spfBjSaVTK2LP3q2jJDKLGCrQt6LhO5LZnwUvNXOwk2apgnGoRuvILN5RntTsHHa
byNrRASbDyuGf5e3Oz+TC678hQKNVNfWPobIsORTy8ZXOCo39AFRjlZCl7mAvk69
09goOe9whzVRPMYg4pQXjqK3dMYw02yjXqLkPLr8os5EWoVZmjD7LDvCXzwj6arU
h78RWaCvT4aSV6m7d9Bth1M4Hjn1Y9fJcoES0+H+hW8/yMW4ArNU42H7rW2D/peQ
g3H4vjXgRougPYyo4ZtXmOQnGNI32eJYOPKKGBN4oDUjoXpHinSkOb5GHIXCjfZB
bd8zyO93Wf8rZrB1859N1zal4+n2BEQoEp5iT4J/f405qWpIUE83Y83ajYrfawiN
SYuGZEWdxvkwN8FcE2YhJwxTytvGYOwQKVqph+yj/0zKs+KuqwuuwglhbR10KEr4
Eb2lNLFkOq47zJ47Q50m4cYoLpx47I+P3sywqWDfkdhYwKYJsouIe6sicgudLU/f
YAXeYn2miorSkWbrDqmXsjkp5aX8/c/33XwVdo/vXDk9IAyjujPWS+maFe0rtyu2
m23K20byeC0lPOFWzEXPoOJ8FuXHDWQ/dLmPDQnxF9aTsckviEdBNXV94P7id478
DBs94eR4BDC79og7ok4kiUaiM5h11bh0EPnaH/wpJFOsLCCQ0V4=
-----END PUBLIC KEY-----
`
	testPrivKeyMLDSA65Pem = `
-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIHiyGgzBI0BLHIHg2KLmGbRjBvLUYfi7QlbA
mmU7gAaJ
-----END PRIVATE KEY-----
`
	testPubKeyMLDSA65Pem = `
-----BEGIN PUBLIC KEY-----
MIIHsjALBglghkgBZQMEAxIDggehAFBQ4Zs0AP+7KK+1Jgk+5PXqQH49PwWG/iQ9
BAqsNhoKngBKxud0jwkwM35MJQ7ZZfqChan7AzOU125/foF11pqa5FmipIO7A4T0
jZiJL1TajAMWhs7t+SrRZEKG9HQTIL0QXU2Nx7qZ7WiuOKx0vZ0HS6dQPgD+ph3p
MJxpvLThfWAIIuJ/CDCcKtxKoOh3LXZWnuN9iskEtgGdFcSg1M/F9uHX9h9E7BUH
Ma96s6WSDDsyHvaLC88hmzw/wFAGZC7oRA05X35IdsLCIq++st84xkoWGL+Z/B8I
5Rms1dyTN6IujZ8kWvBxCRYXTNwAmAko7smNIlAxow9zBuMYikAxR98YYsNOXEDA
WL41sqpmp4bjS4sdIUwJQfGtAQNxFbBToMLEJ/2gqxW4qZOnYsNOAUO5hLFNI69q
h2SVldB07Byc0JL5ouKeye0N0StcAxE2FAAtHhzAnrf48boShZNh5jxmE8CFSxQt
3SL1K8M7NcruZu+JfAMGfzSHOoz7plYeq9C7MvkChKR5Yuyd5MZMMA9MQ6IQG47d
IOVFKoJIfKK6Zu9p1LEOLzckEWDtOr2jES8Sd2L6M5Kj3SD0MLvljjvgVW+4umf9
Y4B15/KOBw+4ALNCibpd/wt2mYqKnGbRcILUSppuY743YFR1zIwhWxgo5sxfIC5L
amE1PitElXlN7nSD0dwxLn1s9C7yW1gMZ5o1G3M3yzgSsf1pYwUbF3y7vI4+kGqV
VxxB3CA+X0SGnmo+uUOd5EPzCzJe3GImw2dLeVQv9/ZF+P0QyqGa5aJLzhXjfGEj
ZMziKJCT/t4U9JVCtvO0s3QGU31RCpJeu96Q0ljtneG4p7K8eWobHnaFDufuZ0mv
5QebivGJVDOjPSm0dh+sV1xTRr9kpcd9KqWnz+huB2oeFezQ9TKEn5UOtNufTtD9
RTC0lwQjFVL4hRfWS3cxENvtkIWS70d58q5+3bv3c2/+qrIA55rmFZU6gAODX/aZ
rsUyfjg56ikWL55jjnTrpSafyvvvClFccv8THE8m+NmQDF0x7nKCUOjgRiRaIqSy
RNVWpgqq1wGTm+roaKNRdun/MGMuuXCKpfAsy5mm6IRcK/dQlQuGJQO+BK4e15E7
/3qpijWzVAxYkEzzCV436GOlm4lVIZcpZO1NQVUdG/p1iewiMADC2ZPVR3Aea1io
TR+JDC0t0aAmaTCpkhSyPcSFnquW964tSIxNc+hpD3ErLWIQbOOJ2NE7+vYZNY9C
ZTX8yCk0ZxagZTOOqednMtyDfHbhVsSmn/5Uw+ndpbFgbCxatonW9IcTaXdPgrqt
8KmkFbA6jTU+kYLYI/zNmURHDgtNJef6U3KDWFAE5q1n1KWxSckUeUxOqDb9hiGQ
zbmPwNBfVir346yQNxiaFm81BnSvyU3e2cnp+5pRwBYvjQC/QKapJeJySF+ikygM
Qzn+H0viMwqHKrQVU9PGFM0uL8uUV+vLremtT9XEsoLD/W6XLL3Vt+eTVC0mlS8X
33D40flCQHMZg6Cpa4yqisDDlmX+7Zw+eE462nozhqlpwE5Pi0gHGM0Ce0G1XVtW
W6fPYeQHH6ujkYp8ApG/pXReiPUsf1eyTyF6BqbeiQ0yGQgm39QHoekuCWrxflTQ
Tkpm4qFS82I3Jxjf6ibwGHvQzj9jOIZFYF9z5LwTfPJARqxdL2/eqRDdInnTGkst
P5Rd3+v8sP+RJ5Yd0y+qGwhXWZuH6yTRc4hM9xMYCvXFjprkSog/AQrspqcIODTK
tz4RwjT3rIj8BYd6FbRXDzaSQQv82zpZs/371plB3KOs7MNdIbElnVxvGsmmd1hB
RoN7YNPJ4oFe0tYbixV3FqKa5wi5gNzs9Jbrz6C1ZMQXEwPChPXcH2awA1k7Agr1
silhReLYqNAUh5zox16q1SQqVGbgnYNOwv6kVVHuiOF8jjjhqErN2+L6h+UO+f+A
vaR0emxEfPyuDmaxzFnHIQorJ91nA56RC9UT7GGYS6Xi+lMBexqx1oLO9uSRTtv7
fzmQgmpwpDexwjTci9KlWGgAVcUmrgW2Hf+MpDC8KWm0MBeeS3zV4jwFAQg3HU+k
DeZYXItIUpx1rl6u3GdDat06dlxG8nYIe0zBhKNg9WtkMGzGpGBDRKNRUsa2DN4q
HiWQZT+7RZWbg93fLD28x/GECC7k3vQk7FJn4Np9glr9xZj5zlcBSq5JT535fkbx
QJOpmLujv/6zpNYrNXHiap8i/qhqz82mCY1FhVvBYAAVZppQAxgncnDC8GDBoX8v
Z884ZQ4BLYNP9mMCSZmVGOLDfD+8cGe4/J4MZn+V/xegnpvUkPZVIwr0trbNnD0V
TwAQzwelB16Yf3kpYGqApVXm4OJSv5NxckcEa7DjFfWS/F66qogROMaRrYazGFm9
0AVu0gY01Z89k4OdvkLe3rGyLoqcXLK+UvHEJwYfnotDQEsAEN3mUr7jEYCCrMUA
UKn8Pa6qfgVNSFYh2J1RkCjMNZ1+R5ByXdJePJtpc1aBuJmoVTs15VHraLciLTXO
5MR5FJnlD6nBrSSyc9GjzBR2j3ShwaqEFMiyq70rtdzaQvB+WXOoDq7pCR0gJSJf
gibCM9nY
-----END PUBLIC KEY-----
`
	// made with ML-DSA-44 of github.com/cloudflare/circl using testPrivKeyMLDSA44Pem, the
	// context testContext and the message testMessage
	testSignatureMLDSA44Base64 = `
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
4PAAAAAAAAAAAAAAAAAAABEkL0I=
`
)

func TestMLDSA44SignerVerifier(t *testing.T) {
	signature, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(testSignatureMLDSA44Base64, "\n", ""))
	if err != nil {
		t.Fatal("unexpected error:", err)
	}

	testSignerVerifier(t, signerVerifierTestVectors{
		newFunc: func(context string, conf *KeyConfig) (SignerVerifier, error) {
			return NewMLDSA44SignerVerifier(context, conf)
		},
		privKeyPem:     testPrivKeyMLDSA44Pem,
		pubKeyPem:      testPubKeyMLDSA44Pem,
		invalidPrivPem: []string{testPrivKeyMLDSA65Pem, testPrivKeyEcDSA224Pem, testPrivKeyEd25519Pem, testPubKeyMLDSA44Pem},
		invalidPubPem:  []string{testPubKeyMLDSA65Pem, testPubKeyEcDSA224Pem, testPubKeyEd25519Pem, testPrivKeyMLDSA44Pem},
		signature:      signature,
	})
}

func TestMLDSA44RejectsOtherParameterSets(t *testing.T) {
	_, err := NewMLDSA44SignerVerifier(testContext, &KeyConfig{PrivKeyData: &testPrivKeyMLDSA65Pem})
	if err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("loading an ML-DSA-65 private key should fail with an error naming the parameter set, got: %v", err)
	}
	_, err = NewMLDSA44SignerVerifier(testContext, &KeyConfig{PubKeyData: &testPubKeyMLDSA65Pem})
	if err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("loading an ML-DSA-65 public key should fail with an error naming the parameter set, got: %v", err)
	}
}
