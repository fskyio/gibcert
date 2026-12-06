// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gitfield.org/fsky/gibcert/internal/buildinfo"
	"gitfield.org/fsky/gibcert/internal/receive"
)

const usage = `usage: gibcert-receive [flags]

gibcert-receive is the remote target receiver for gibcert SSH deployments.
It reads one JSON request on standard input, installs staged certificate or
ECH material according to its local policy, and writes one JSON response on
standard output.

flags:
  --allow-dir PATH      restrict file destinations to inside PATH (repeatable)
  --no-hooks            refuse requests carrying before or after hooks
  --allow-hook COMMAND  permit only exact-match hook commands (repeatable)
  --version             print build version information and exit
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("gibcert-receive", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, usage) }

	var allowDirs stringList
	var allowHooks stringList
	var noHooks bool
	var showVersion bool
	fs.Var(&allowDirs, "allow-dir", "restrict file destinations to inside PATH (repeatable)")
	fs.BoolVar(&noHooks, "no-hooks", false, "refuse requests carrying before or after hooks")
	fs.Var(&allowHooks, "allow-hook", "permit only exact-match hook commands (repeatable)")
	fs.BoolVar(&showVersion, "version", false, "print build version information")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(errOut, "gibcert-receive: takes no positional arguments")
		fs.Usage()
		return 2
	}
	if showVersion {
		fmt.Fprintf(out, "gibcert-receive %s\n", buildinfo.Version)
		fmt.Fprintf(out, "commit: %s\n", buildinfo.Commit)
		fmt.Fprintf(out, "date:   %s\n", buildinfo.Date)
		fmt.Fprintf(out, "built:  %s\n", buildinfo.BuiltBy)
		return 0
	}

	policy := receive.Policy{
		AllowDirs:  allowDirs,
		NoHooks:    noHooks,
		AllowHooks: allowHooks,
	}
	if err := policy.Validate(); err != nil {
		fmt.Fprintf(errOut, "gibcert-receive: %v\n", err)
		return 2
	}
	return receive.Serve(in, out, errOut, policy)
}
