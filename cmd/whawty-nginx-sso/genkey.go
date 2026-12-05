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

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/urfave/cli"
	"github.com/whawty/nginx-sso/cookie"
)

// writeKey writes the key to the file or to stdout if no file is given. Existing files are
// never overwritten.
func writeKey(filename string, key []byte, perm os.FileMode) error {
	if filename == "" {
		_, err := os.Stdout.Write(key)
		return err
	}
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err = f.Write(key); err != nil {
		f.Close() //nolint:errcheck
		return err
	}
	return f.Close()
}

func cmdGenKey(c *cli.Context) error {
	algorithm := c.String("algorithm")
	if algorithm == "" {
		return cli.NewExitError("please specify the algorithm using --algorithm, supported algorithms are: "+strings.Join(cookie.Algorithms(), ", "), 1)
	}

	privPem, pubPem, err := cookie.GenerateKey(algorithm)
	if err != nil {
		return cli.NewExitError(err.Error(), 1)
	}

	if err = writeKey(c.String("private-key"), privPem, 0600); err != nil {
		return cli.NewExitError(fmt.Sprintf("failed to write private key: %v", err), 2)
	}
	if err = writeKey(c.String("public-key"), pubPem, 0644); err != nil {
		return cli.NewExitError(fmt.Sprintf("failed to write public key: %v", err), 2)
	}
	return nil
}
