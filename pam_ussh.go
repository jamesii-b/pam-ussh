//go:build darwin || linux
// +build darwin linux

/*
Copyright (c) 2017 Uber Technologies, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"io/ioutil"
	"log/syslog"
	"net"
	"os"
	"path"
	"runtime"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	defaultUserCA = "/etc/ssh/trusted_user_ca"
	defaultGroup  = ""
)

// AuthResult is the result of the authentcate function.
type AuthResult int

const (
	// AuthError is a failure.
	AuthError AuthResult = iota
	// AuthSuccess is a success.
	AuthSuccess
)

func pamLog(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)

	l, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_WARNING, "pam-ussh")
	if err == nil {
		l.Warning(msg)
	}

	f, err := os.OpenFile("/tmp/pam_ussh.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err == nil {
		fmt.Fprintln(f, msg)
		f.Sync() // Force flush to disk immediately
		f.Close()
	}
}

// authenticate validates certs loaded on the ssh-agent at the other end of
// AuthSock.
func authenticate(w io.Writer, uid int, username, ca string, principals map[string]struct{}) AuthResult {
	pamLog("authenticate() called: username=%s ca=%s", username, ca)
	pamLog("EUID=%d, UID=%d, GID=%d", os.Geteuid(), os.Getuid(), os.Getegid())

	defer func() {
		if r := recover(); r != nil {
			pamLog("PANIC in authenticate(): %v", r)
		}
	}()

	authSock := os.Getenv("SSH_AUTH_SOCK")
	if authSock == "" {
		pamLog("SSH_AUTH_SOCK not set in environment")
		fmt.Fprint(w, "No SSH_AUTH_SOCK")
		return AuthError
	}

	origEUID := os.Geteuid()
	pamLog("Current EUID: %d, target UID: %d", origEUID, uid)
	pamLog("SSH_AUTH_SOCK check passed, proceeding to socket dial")

	// NOTE: Dropping privileges was disabled because it causes Go runtime issues.
	// We'll try to access the socket as-is. If it fails due to permissions,
	// the error handling below will catch it.

	pamLog("About to dial agent socket: %s", authSock)
	pamLog("Current process credentials: UID=%d EUID=%d GID=%d EGID=%d", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid())
	pamLog("Executing net.Dial...")

	agentSock, err := net.Dial("unix", authSock)
	if err != nil {
		pamLog("FAILED to connect to agent socket %s: %v", authSock, err)
		// Check if socket exists and is accessible
		stat, statErr := os.Stat(authSock)
		if statErr != nil {
			pamLog("Socket stat error: %v", statErr)
		} else {
			pamLog("Socket info: mode=%v size=%d", stat.Mode(), stat.Size())
		}
		// if we're here, we probably can't stat the socket to get the owner uid
		// to decorate the logs, but we might be able to read the parent directory.
		ownerUID := ownerUID(path.Dir(authSock))
		pamLog("error opening auth sock (sock owner: %d/%s) by (caller: %d/%s)",
			ownerUID, getUsername(ownerUID), os.Getuid(), username)
		return AuthError
	}

	pamLog("Successfully dialed unix socket")
	defer agentSock.Close()

	a := agent.NewClient(agentSock)
	pamLog("Created agent client")

	keys, err := a.List()
	if err != nil {
		pamLog("Error listing keys: %v", err)
		return AuthError
	}

	pamLog("Successfully connected to agent at %s, found %d keys", authSock, len(keys))

	if len(keys) == 0 {
		pamLog("No certs loaded.\n")
		return AuthError
	}

	pamLog("Found %d certificates in agent", len(keys))

	caBytes, err := ioutil.ReadFile(ca)
	if err != nil {
		pamLog("error reading ca: %v\n", err)
		return AuthError
	}

	pamLog("Read CA file from %s, size=%d bytes", ca, len(caBytes))

	var caPubkeys []ssh.PublicKey
	in := caBytes
	for {
		pubKey, _, _, rest, err := ssh.ParseAuthorizedKey(in)
		if err != nil {
			pamLog("skipping bad public key: %v", err)
		} else {
			caPubkeys = append(caPubkeys, pubKey)
			pamLog("Loaded CA pubkey: type=%s fp=%s", pubKey.Type(), ssh.FingerprintSHA256(pubKey))
		}
		if len(rest) == 0 {
			break
		}
		in = rest
	}

	pamLog("Loaded %d CA pubkeys from %s", len(caPubkeys), ca)

	c := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			for _, k := range caPubkeys {
				if bytes.Equal(auth.Marshal(), k.Marshal()) {
					return true
				}
			}
			return false
		},
	}
	pamLog("Found %d keys in agent", len(keys))
	for idx := range keys {
		pamLog("Processing key %d of %d", idx, len(keys))

		pubKey, err := ssh.ParsePublicKey(keys[idx].Marshal())
		if err != nil {
			pamLog("Failed ParsePublicKey check for key %d: %v", idx, err)
			continue
		}

		pamLog("Parsed key %d: type=%T", idx, pubKey)

		cert, ok := pubKey.(*ssh.Certificate)
		if !ok {
			pamLog("Key %d is not a certificate, it's type %T", idx, pubKey)
			continue
		}

		if cert != nil {
			pamLog("Checking certificate %d with serial %d", idx, cert.Serial)
			pamLog("Cert signing CA fp: %s", ssh.FingerprintSHA256(cert.SignatureKey))
			for _, p := range cert.ValidPrincipals {
				pamLog("Principle %s", p)
			}
		}

		if err := c.CheckCert(username, cert); err != nil {
			pamLog("Failed CheckCert check: %v", err)
			continue
		}

		if !c.IsUserAuthority(cert.SignatureKey) {
			pamLog("certificate signed by unrecognized authority (cert CA fp=%s)", ssh.FingerprintSHA256(cert.SignatureKey))
			for i, k := range caPubkeys {
				pamLog("  trusted CA[%d] fp=%s", i, ssh.FingerprintSHA256(k))
			}
			continue
		}

		// for the ssh agent to sign some data validating that they do in fact
		// have the private key
		randBytes := make([]byte, 32)
		if _, err := rand.Read(randBytes); err != nil {
			pamLog("Error grabbing random bytes: %v\n", err)
			return AuthError
		}

		signedData, err := a.Sign(pubKey, randBytes)
		if err != nil {
			pamLog("error signing data: %v\n", err)
			return AuthError
		}

		if err := pubKey.Verify(randBytes, signedData); err != nil {
			pamLog("signature verification failed: %v\n", err)
			return AuthError
		}

		if len(principals) == 0 {
			pamLog("Authentication succeeded for %q (cert %q, %d)",
				username, cert.ValidPrincipals[0], cert.Serial)
			return auth_via_secuird(uid, username, ca, cert.Serial)

		}

		for _, p := range cert.ValidPrincipals {
			if _, ok := principals[p]; ok {
				pamLog("Authentication succeded for %s. Matched principal %s, cert %d",
					cert.ValidPrincipals[0], p, cert.Serial)
				return auth_via_secuird(uid, username, ca, cert.Serial)

			}
		}
	}
	pamLog("no valid certs found")
	return AuthError
}

func auth_via_secuird(uid int, username, ca string, certSerial uint64) AuthResult {
	pamLog("Sudo Request Validation for %s", username)

	status, err := VerifySudoWithSecuird(uid, username, certSerial)

	if err != nil {
		pamLog("Sudo verification failed for %s: %v", username, err)
		return AuthError
	}
	if status {
		pamLog("Sudo check passed for %s", username)
		return AuthSuccess
	} else {
		pamLog("User %s is not a sudoer", username)
		return AuthError
	}
}

func loadValidPrincipals(principals string) (map[string]struct{}, error) {
	f, err := os.Open(principals)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	p := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		p[scanner.Text()] = struct{}{}
	}
	return p, nil
}

func pamAuthenticate(w io.Writer, uid int, username string, argv []string) AuthResult {
	runtime.GOMAXPROCS(1)

	pamLog("PAM AUTH START: username=%s uid=%d argv=%v", username, uid, argv)

	// Debug: log all environment variables
	for _, env := range os.Environ() {
		if len(env) < 200 {
			pamLog("ENV: %s", env)
		}
	}

	userCA := defaultUserCA
	group := defaultGroup
	authorizedPrincipals := make(map[string]struct{})

	for _, arg := range argv {
		opt := strings.Split(arg, "=")
		switch opt[0] {
		case "ca_file":
			userCA = opt[1]
			pamLog("ca_file set to %s", userCA)
		case "group":
			group = opt[1]
			pamLog("group set to %s", group)
		case "authorized_principals":
			for _, s := range strings.Split(opt[1], ",") {
				authorizedPrincipals[s] = struct{}{}
			}
		case "authorized_principals_file":
			ap, err := loadValidPrincipals(opt[1])
			if err != nil {
				pamLog("%v", err)
				return AuthError
			}
			authorizedPrincipals = ap
		default:
			pamLog("unkown option: %s\n", opt[0])
		}
	}

	if len(group) == 0 || isMemberOf(group) {
		return authenticate(w, uid, username, userCA, authorizedPrincipals)
	}

	return AuthSuccess
}

func main() {}
