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

package acmeclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"
	"gitfield.org/fsky/gibcert/internal/challenge"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/onion"
	"gitfield.org/fsky/gibcert/internal/renew"
	"gitfield.org/fsky/gibcert/internal/secrets"
	"gitfield.org/fsky/gibcert/internal/storage"
)

const challengeDNSPersist01 = acme.ChallengeTypeDNSPersist01

// PostIssueError wraps an error that occurred after a CA had already issued the
// certificate, while storing it or later (for example, TLSA DNS publication).
// Callers such as CA failover must not retry issuance at another CA for it.
type PostIssueError struct {
	Err error
}

func (e *PostIssueError) Error() string { return e.Err.Error() }
func (e *PostIssueError) Unwrap() error { return e.Err }

type IssueOptions struct {
	Out         io.Writer
	In          io.Reader
	NewKey      bool
	AccountName string
	CAName      string
	// Warn receives warnings that need the operator's attention even when Out
	// is discarded. When nil they are written to Out.
	Warn func(msg string)
}

const defaultPropagationTimeout = 120 * time.Second

var dnsPresenters = map[string]func(*config.Provider, io.Reader, io.Writer) challenge.Presenter{
	"manual": func(_ *config.Provider, in io.Reader, out io.Writer) challenge.Presenter {
		return &challenge.DNSManual{In: in, Out: out}
	},
	"exec": func(p *config.Provider, _ io.Reader, out io.Writer) challenge.Presenter {
		return &challenge.DNSExec{Provider: p, Out: out}
	},
	"rfc2136":  nsupdateDNSPresenter,
	"nsupdate": nsupdateDNSPresenter,
	"powerdns": powerDNSPresenter,
	"pdns":     powerDNSPresenter,
}

func Issue(ctx context.Context, c *Client, cert *config.Certificate, store *storage.Store, cfg *config.Config, opts IssueOptions) error {
	gc := cfg.GlobalChallenge
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}

	// Finish an interrupted earlier update before building on what is stored,
	// and find out about storage problems before the CA issues anything.
	if err := store.RecoverCert(cert.Name); err != nil {
		return err
	}

	var certKey crypto.Signer
	var err error
	if cert.TLSA != nil {
		d, err := SelectTLSAKey(cert, store, opts.NewKey, out, time.Now())
		if err != nil {
			return err
		}
		certKey = d.Key
	}
	if certKey == nil && cert.Key.Reuse && !opts.NewKey {
		existing, err := storage.ReadKey(store.CertPaths(cert.Name).Key)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read existing cert key: %w", err)
		}
		if existing != nil && storage.KeyMatchesSpec(existing.Public(), cert.Key) {
			certKey = existing
		}
	}
	if certKey == nil {
		certKey, err = storage.GenerateKey(cert.Key)
		if err != nil {
			return fmt.Errorf("generate cert key: %w", err)
		}
	}

	chType := cert.Challenge.Type
	if chType == "" && gc != nil {
		chType = gc.Type
	}

	onionRoots, err := distinctOnionRoots(cert.Names)
	if err != nil {
		return err
	}
	var onionKeys map[string]*onion.Key
	if cert.Onion != nil && (len(cert.Onion.HSDirs) > 0 || len(cert.Onion.SecretKeys) > 0) {
		onionKeys, err = loadOnionKeys(ctx, cert.Onion)
		if err != nil {
			return fmt.Errorf("load onion keys: %w", err)
		}
	}
	if chType == acme.ChallengeTypeOnionCSR01 {
		for _, root := range onionRoots {
			if onionKeys[root] == nil {
				return fmt.Errorf("onion-csr-01: no configured hidden service key matches %s", root)
			}
		}
	}

	fmt.Fprintf(out, "issuing %s (names: %s)\n", cert.Name, strings.Join(cert.Names, " "))

	ids := make([]acme.Identifier, 0, len(cert.Names))
	for _, name := range cert.Names {
		idType := "dns"
		if config.IsIPName(name) {
			idType = "ip"
		}
		ids = append(ids, acme.Identifier{Type: idType, Value: name})
	}
	profile := config.EffectiveProfile(cfg, cert, opts.CAName)
	if profile != "" {
		fmt.Fprintf(out, "  requesting profile: %s\n", profile)
	}
	accountName := opts.AccountName
	if accountName == "" {
		accountName = cert.Account
	}
	replaces := ariReplaces(store, cert.Name, accountName, c.DirectoryURL(), out)
	order, err := c.newOrder(ctx, acme.Order{Identifiers: ids, Profile: profile, Replaces: replaces}, out)
	if err != nil {
		return fmt.Errorf("authorize order: %w", err)
	}

	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	var httpStandalone challenge.HTTP01Responder
	var tlsAlpn challenge.TLSALPN01Responder
	switch chType {
	case "http-01":
		listen := cert.Challenge.Listen
		if listen == "" && gc != nil {
			listen = gc.Listen
		}
		if listen != "" {
			httpStandalone, err = challenge.StartHTTP01Standalone(listen)
			if err != nil {
				return fmt.Errorf("http-01 standalone: %w", err)
			}
			cleanups = append(cleanups, func() {
				sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpStandalone.Shutdown(sctx)
			})
		}
	case "tls-alpn-01":
		tlsAlpn, err = challenge.StartTLSALPN01Standalone(cert.Challenge.Listen)
		if err != nil {
			return fmt.Errorf("tls-alpn-01 standalone: %w", err)
		}
		cleanups = append(cleanups, func() { _ = tlsAlpn.Shutdown() })
	}

	persistCAIdentifier := ""
	persistAccountURI := ""
	if chType == acme.ChallengeTypeDNSPersist01 {
		caName := opts.CAName
		if caName == "" {
			caName = cert.CA
		}
		ca := findCAProfile(cfg, caName)
		if ca == nil || ca.PersistIdentifier == "" {
			return fmt.Errorf("dns-persist-01: ca %q has no persist-identifier configured", caName)
		}
		persistCAIdentifier = ca.PersistIdentifier
		persistAccountURI = c.AccountURL()
	}

	type pendingAuthz struct {
		authz      acme.Authorization
		identifier string
		chal       acme.Challenge
	}
	var pending []pendingAuthz

	for _, authzURL := range order.Authorizations {
		authz, err := c.acme.GetAuthorization(ctx, c.account, authzURL)
		if err != nil {
			return fmt.Errorf("get authz: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}

		var chal acme.Challenge
		found := false
		for _, ch := range authz.Challenges {
			if ch.Type == chType {
				chal = ch
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("authz %s: no %s challenge offered by CA", authz.Identifier.Value, chType)
		}

		switch chType {
		case "http-01":
			cleanup, err := presentHTTP01(cert, gc, httpStandalone, chal.Token, chal.KeyAuthorization)
			if err != nil {
				return fmt.Errorf("http-01 present: %w", err)
			}
			cleanups = append(cleanups, cleanup)

		case "tls-alpn-01":
			tlsCert, err := acme.TLSALPN01ChallengeCert(chal)
			if err != nil {
				return fmt.Errorf("tls-alpn-01 cert: %w", err)
			}
			cleanup, err := tlsAlpn.Present(authz.Identifier.Value, *tlsCert)
			if err != nil {
				return fmt.Errorf("tls-alpn-01 present: %w", err)
			}
			cleanups = append(cleanups, cleanup)

		case "dns-01":
			record := chal.DNS01KeyAuthorization()
			baseDomain := strings.TrimPrefix(authz.Identifier.Value, "*.")
			fqdn := aliasFQDN(cert.Challenge, baseDomain)

			// Routes match the certificate name, not the record name, which an
			// alias may place in another zone.
			providerName := cert.Challenge.Providers.For(baseDomain)
			provider := findProvider(cfg, providerName)
			if provider == nil {
				return fmt.Errorf("dns-01: provider %q for %s not found", providerName, baseDomain)
			}
			timeout := defaultPropagationTimeout
			if cert.Challenge.PropagationTimeout != nil {
				timeout = *cert.Challenge.PropagationTimeout
			}
			cleanup, err := presentDNS(ctx, provider, fqdn, record, baseDomain, authz.Identifier.Value, timeout, in, out)
			if err != nil {
				return fmt.Errorf("dns-01 present: %w", err)
			}
			cleanups = append(cleanups, cleanup)

			if provider.Driver != "manual" && !provider.HandlesPropagation && timeout > 0 {
				fmt.Fprintf(out, "  %s: waiting for DNS propagation (up to %s)\n", fqdn, timeout)
				checker := &challenge.DNSChecker{}
				if err := checker.Wait(ctx, fqdn, record, timeout); err != nil {
					return fmt.Errorf("dns-01 propagation: %w", err)
				}
			}

		case acme.ChallengeTypeDNSPersist01:
			base := strings.TrimPrefix(authz.Identifier.Value, "*.")
			recordName := challenge.DNSPersistRecordName(base)
			if cert.Challenge.AliasFQDN != "" {
				recordName = strings.TrimSuffix(cert.Challenge.AliasFQDN, ".")
			} else if cert.Challenge.AliasDomain != "" {
				recordName = challenge.DNSPersistRecordName(base + "." + strings.TrimSuffix(cert.Challenge.AliasDomain, "."))
			}
			issuerDomainNames, accountURI, err := dnsPersistChallengeExpectations(chal, persistCAIdentifier, persistAccountURI)
			if err != nil {
				return err
			}
			res, err := challenge.VerifyDNSPersistFQDNWithOptions(ctx, recordName, challenge.DNSPersistVerifyOptions{
				IssuerDomainNames: issuerDomainNames,
				AccountURI:        accountURI,
				RequireWildcard:   authz.Wildcard,
			})
			if err != nil {
				return fmt.Errorf("dns-persist-01 verify: %w", err)
			}
			if !res.Matched {
				return fmt.Errorf("dns-persist-01: standing record at %s does not authorize account %s for %s; install it with `gibcert dns-persist install %s`", res.RecordName, accountURI, strings.Join(issuerDomainNames, ", "), cert.Name)
			}
			fmt.Fprintf(out, "  %s: standing record present at %s\n", authz.Identifier.Value, res.RecordName)

		case acme.ChallengeTypeOnionCSR01:
			root, err := onion.Root(authz.Identifier.Value)
			if err != nil {
				return fmt.Errorf("onion-csr-01: %w", err)
			}
			key := onionKeys[root]
			if key == nil {
				return fmt.Errorf("onion-csr-01: no configured hidden service key matches %s", root)
			}
			if eq, ok := certKey.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(key.Public()) {
				return fmt.Errorf("onion-csr-01: certificate key must not be the same as the .onion hidden service key (RFC 9799 section 3.2)")
			}
			chalCSR, err := onion.BuildChallengeCSR(key, chal.Nonce)
			if err != nil {
				return fmt.Errorf("onion-csr-01 for %s: %w", authz.Identifier.Value, err)
			}
			chal.Payload = struct {
				CSR string `json:"csr"`
			}{
				CSR: base64.RawURLEncoding.EncodeToString(chalCSR),
			}
			fmt.Fprintf(out, "  %s: signed onion-csr-01 challenge CSR\n", authz.Identifier.Value)

		default:
			return fmt.Errorf("unsupported challenge type %q", chType)
		}

		pending = append(pending, pendingAuthz{
			authz:      authz,
			identifier: authz.Identifier.Value,
			chal:       chal,
		})
	}

	// All challenges are presented (and, for dns-01, propagated to the
	// authoritative nameservers) before any challenge is initiated. Two
	// authorizations for the same FQDN -- e.g. fsky.net plus *.fsky.net --
	// share one TXT RRset; validating one before the other is published lets
	// Boulder's recursive resolvers cache the partial RRset, after which the
	// second validation sees stale data and reports "Incorrect TXT record".
	for _, p := range pending {
		if _, err := c.acme.InitiateChallenge(ctx, c.account, p.chal); err != nil {
			return fmt.Errorf("initiate challenge: %w", err)
		}
		if _, err := c.acme.PollAuthorization(ctx, c.account, p.authz); err != nil {
			if len(p.chal.AuthKey) > 0 {
				return fmt.Errorf("wait authorization for %s: %w (CA advertised an authKey for Tor hidden service client authentication; private services using authorized_clients must authorize the CA key)", p.identifier, err)
			}
			return fmt.Errorf("wait authorization for %s: %w", p.identifier, err)
		}
		fmt.Fprintf(out, "  %s: authorization valid\n", p.identifier)
	}

	csrDER, err := makeCSR(certKey, cert.Names)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}
	order, err = finalizeOrder(ctx, c, order, csrDER, onionRoots, onionKeys, cert.Onion, out)
	if err != nil {
		return fmt.Errorf("finalize order: %w", err)
	}
	if order.Certificate == "" {
		return fmt.Errorf("order has no certificate URL after finalize")
	}
	chains, err := c.acme.GetCertificateChain(ctx, c.account, order.Certificate)
	if err != nil {
		return fmt.Errorf("download certificate chain: %w", err)
	}
	if len(chains) == 0 {
		return fmt.Errorf("CA returned no chains")
	}
	selected, chain, err := selectChain(chains, cert.PreferredChain)
	if err != nil {
		return fmt.Errorf("preferred-chain %q: %w", cert.PreferredChain, err)
	}
	leaf, err := validateIssuedChain(chain, certKey, cert.Names, time.Now())
	if err != nil {
		return fmt.Errorf("validate issued certificate chain: %w", err)
	}

	meta := storage.CertMeta{
		Name:         cert.Name,
		Account:      accountName,
		CA:           opts.CAName,
		IssuerType:   "acme",
		Directory:    c.DirectoryURL(),
		Names:        append([]string(nil), cert.Names...),
		SerialNumber: leaf.SerialNumber.String(),
		NotBefore:    leaf.NotBefore,
		NotAfter:     leaf.NotAfter,
		IssuedAt:     time.Now().UTC(),
		Profile:      &profile,
	}
	if existing, err := store.LoadCertMeta(cert.Name); err == nil {
		meta.Deploys = existing.Deploys
		meta.DeployFailures = existing.DeployFailures
		meta.TLSA = existing.TLSA
	}

	keyPEM, err := storage.EncodeKey(certKey)
	if err != nil {
		return fmt.Errorf("encode privkey: %w", err)
	}
	generation := newGeneration(meta, order.Certificate, selected, chain, leaf, keyPEM)
	meta = generation.Meta
	archivedKey, err := store.CommitCert(cert.Name, generation, time.Now())
	if err != nil {
		return &PostIssueError{Err: fmt.Errorf("store certificate: %w", err)}
	}
	paths := store.CertPaths(cert.Name)
	if archivedKey != "" {
		fmt.Fprintf(out, "archived previous privkey: %s\n", archivedKey)
		if err := storage.PrunePrivateKeyArchives(paths.Dir, archivedKey); err != nil {
			return &PostIssueError{Err: fmt.Errorf("prune previous privkey archives: %w", err)}
		}
	}

	if cert.TLSA != nil {
		tlsaMeta, err := reconcileTLSA(ctx, store, cfg, cert, certKey, out, opts.Warn)
		if err != nil {
			return &PostIssueError{Err: fmt.Errorf("tlsa reconcile: %w", err)}
		}
		meta.TLSA = tlsaMeta
		if err := store.SaveCertMeta(cert.Name, meta); err != nil {
			return &PostIssueError{Err: fmt.Errorf("write cert metadata: %w", err)}
		}
	}

	fmt.Fprintf(out, "stored:\n  %s\n  %s\n  %s\n  %s\n  %s\n", paths.Cert, paths.Chain, paths.Fullchain, paths.CredentialList, paths.Key)
	return nil
}

// newGeneration returns what to store for a certificate with the selected one
// of the chains that the CA offers at certURL.
func newGeneration(meta storage.CertMeta, certURL string, selected acme.Certificate, chain [][]byte, leaf *x509.Certificate, keyPEM []byte) storage.CertGeneration {
	meta.CertificateURL = certURL
	meta.ChainURL = selected.URL
	// These are usually not available for a while, so `renew` fetches them
	// instead of delaying this certificate.
	meta.OptionalAlternates = nil
	for _, url := range selected.OptionalAlternates {
		meta.OptionalAlternates = append(meta.OptionalAlternates, storage.CertOptionalAlternate{URL: url})
	}
	return storage.CertGeneration{
		Material: storage.Material{
			Cert:           storage.EncodeCerts(chain[0]),
			Chain:          storage.EncodeCerts(chain[1:]...),
			Fullchain:      storage.EncodeCerts(chain...),
			CredentialList: credentialPath(selected.Properties, chain, leaf),
			Key:            keyPEM,
		},
		Meta: meta,
	}
}

// ReselectChain stores the chain that the current configuration prefers for an
// already issued certificate. It downloads the chains the CA offers for it
// again, without a new order, and changes neither the certificate nor its key.
// On failure the stored chain is kept. The caller holds the state lock.
func ReselectChain(ctx context.Context, store *storage.Store, cert *config.Certificate, httpClient *http.Client, out io.Writer) error {
	if err := store.RecoverCert(cert.Name); err != nil {
		return err
	}
	meta, err := store.LoadCertMeta(cert.Name)
	if err != nil {
		return fmt.Errorf("load cert metadata: %w", err)
	}
	stored, err := store.ReadCertMaterial(cert.Name)
	if err != nil {
		return err
	}
	storedLeaf, err := stored.Leaf()
	if err != nil {
		return err
	}
	key, err := storage.ReadKey(store.CertPaths(cert.Name).Key)
	if err != nil {
		return fmt.Errorf("read privkey: %w", err)
	}
	client, err := loadExisting(ctx, store, meta.Account, meta.Directory, httpClient)
	if err != nil {
		return err
	}
	chains, err := client.acme.GetCertificateChain(ctx, client.account, meta.CertificateURL)
	if err != nil {
		return fmt.Errorf("download certificate chain: %w; if the CA no longer offers it, `gibcert issue %s` gets a new certificate", err, cert.Name)
	}
	selected, chain, err := selectChain(chains, cert.PreferredChain)
	if err != nil {
		return fmt.Errorf("preferred-chain %q: %w", cert.PreferredChain, err)
	}
	leaf, err := validateIssuedChain(chain, key, meta.Names, time.Now())
	if err != nil {
		return fmt.Errorf("validate certificate chain: %w", err)
	}
	if !leaf.Equal(storedLeaf) {
		return errors.New("the CA returned a chain for another certificate")
	}
	if _, err := store.CommitCert(cert.Name, newGeneration(*meta, meta.CertificateURL, selected, chain, leaf, stored.Key), time.Now()); err != nil {
		return fmt.Errorf("store certificate chain: %w", err)
	}
	fmt.Fprintf(out, "%s: stored the chain from %s\n", cert.Name, selected.URL)
	return nil
}

// maxNotBeforeSkew tolerates a CA that does not backdate notBefore while the
// local clock runs slightly behind. notAfter stays strict.
const maxNotBeforeSkew = 5 * time.Minute

// validateIssuedChain checks the returned material before any canonical state
// changes. The supplied chain need not terminate at a system-trusted root:
// private ACME servers and chains omitting their root are supported. Every
// requested name must appear literally among the leaf SANs, using the same
// rule as the renewal decision; extra SANs added by the CA are accepted.
func validateIssuedChain(chain [][]byte, key crypto.Signer, names []string, now time.Time) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("chain contained no certificates")
	}
	parsed := make([]*x509.Certificate, len(chain))
	merkleTree := false
	for i, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parse certificate %d: %w", i+1, err)
		}
		if now.Add(maxNotBeforeSkew).Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, fmt.Errorf("certificate %d is not currently valid", i+1)
		}
		if i == 0 {
			merkleTree = isMerkleTreeCertificate(cert)
		}
		for _, id := range cert.UnhandledCriticalExtensions {
			// checkMerkleTreeIssuer handles this one below.
			if merkleTree && i == 1 && id.Equal(oidMTCCertificationAuthority) {
				continue
			}
			return nil, fmt.Errorf("certificate %d has unhandled critical extensions", i+1)
		}
		parsed[i] = cert
	}
	leaf := parsed[0]
	publicKey, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !publicKey.Equal(key.Public()) {
		return nil, errors.New("leaf public key does not match CSR/private key")
	}
	if leaf.IsCA {
		return nil, errors.New("leaf is a CA certificate")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 {
		return nil, errors.New("leaf key usage does not permit TLS")
	}
	if len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 0 {
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				serverAuth = true
			}
		}
		if !serverAuth {
			return nil, errors.New("leaf extended key usage does not permit TLS server authentication")
		}
	}
	if name, missing := renew.MissingSAN(leaf, names); missing {
		return nil, fmt.Errorf("leaf does not list requested name %q", name)
	}
	for i := range len(parsed) - 1 {
		check := parsed[i].CheckSignatureFrom
		if merkleTree && i == 0 {
			check = func(ca *x509.Certificate) error { return checkMerkleTreeIssuer(leaf, ca) }
		}
		if err := check(parsed[i+1]); err != nil {
			return nil, fmt.Errorf("certificate %d is not signed by certificate %d: %w", i+1, i+2, err)
		}
	}
	return leaf, nil
}

// selectChain picks the chain to store from the alternates the ACME client downloaded.
// chains[0] is the CA's default; when a preferred issuer is configured, the
// alternates are scanned for one whose topmost certificate matches. Each
// acme.Certificate carries the whole chain as PEM, which is also returned decoded
// to the DER blocks the storage layer writes.
func selectChain(chains []acme.Certificate, preferred string) (acme.Certificate, [][]byte, error) {
	for _, ch := range chains {
		der, err := pemChainToDER(ch.ChainPEM)
		if err != nil {
			return acme.Certificate{}, nil, err
		}
		if preferred == "" || renew.ChainMatches(der, preferred) {
			return ch, der, nil
		}
	}
	return acme.Certificate{}, nil, fmt.Errorf("no offered chain matched")
}

func pemChainToDER(chainPEM []byte) ([][]byte, error) {
	var ders [][]byte
	rest := chainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		ders = append(ders, block.Bytes)
	}
	if len(ders) == 0 {
		return nil, fmt.Errorf("chain contained no certificates")
	}
	return ders, nil
}

func findProvider(cfg *config.Config, name string) *config.Provider {
	for _, p := range cfg.Providers {
		if p.Name == name {
			return p
		}
	}
	return nil
}

func findCAProfile(cfg *config.Config, name string) *config.CA {
	if name == "" {
		return nil
	}
	return config.CAProfiles(cfg.CAs)[name]
}

func presentHTTP01(cert *config.Certificate, gc *config.GlobalChallenge, standalone challenge.HTTP01Responder, token, keyAuth string) (func(), error) {
	if standalone != nil {
		return standalone.Present(token, keyAuth)
	}
	webroot := cert.Challenge.Webroot
	if webroot == "" && gc != nil {
		webroot = gc.Webroot
	}
	h := &challenge.HTTP01Webroot{Webroot: webroot}
	return h.Present(token, keyAuth)
}

func aliasFQDN(spec config.ChallengeSpec, baseDomain string) string {
	if spec.AliasFQDN != "" {
		return spec.AliasFQDN
	}
	if spec.AliasDomain != "" {
		return "_acme-challenge." + baseDomain + "." + spec.AliasDomain
	}
	return "_acme-challenge." + baseDomain
}

func presentDNS(ctx context.Context, p *config.Provider, fqdn, value, domain, identifier string, timeout time.Duration, in io.Reader, out io.Writer) (func(), error) {
	factory := dnsPresenters[p.Driver]
	if factory == nil {
		return nil, fmt.Errorf("unsupported dns driver %q", p.Driver)
	}
	return factory(p, in, out).Present(ctx, challenge.Request{
		FQDN:       fqdn,
		Value:      value,
		Domain:     domain,
		Identifier: identifier,
		Timeout:    timeout,
	})
}

func nsupdateDNSPresenter(p *config.Provider, _ io.Reader, out io.Writer) challenge.Presenter {
	return &challenge.DNSNSUpdate{Provider: p, Out: out}
}

func powerDNSPresenter(p *config.Provider, _ io.Reader, out io.Writer) challenge.Presenter {
	return &challenge.DNSPowerDNS{Provider: p, Out: out}
}

func dnsPersistChallengeExpectations(chal acme.Challenge, configuredIssuer, accountURI string) ([]string, string, error) {
	issuers := []string{configuredIssuer}
	if len(chal.IssuerDomainNames) > 0 {
		if len(chal.IssuerDomainNames) > 10 {
			return nil, "", fmt.Errorf("dns-persist-01: challenge has %d issuer-domain-names, want at most 10", len(chal.IssuerDomainNames))
		}
		issuers = chal.IssuerDomainNames
	}
	for _, issuer := range issuers {
		issuer = strings.TrimSpace(issuer)
		if issuer == "" || strings.HasSuffix(issuer, ".") || strings.ToLower(issuer) != issuer || len(issuer) > 253 {
			return nil, "", fmt.Errorf("dns-persist-01: malformed issuer-domain-name %q", issuer)
		}
	}
	if chal.AccountURI != "" {
		accountURI = chal.AccountURI
	}
	if accountURI == "" {
		return nil, "", fmt.Errorf("dns-persist-01: challenge/account has no accounturi")
	}
	return issuers, accountURI, nil
}

// newOrder creates an order, transparently retrying without the ARI "replaces"
// field if the CA may have rejected that field. The renewal itself is still
// valid, so we drop the hint and try again.
//
// RFC 9773 section 5 defines "alreadyReplaced" for a predecessor that already
// has a replacement, but no type for the other checks. Boulder answers
// "malformed" for a certificate it cannot look up, which includes every Merkle
// Tree Certificate for now, and "unauthorized" for one of another account. Both
// types have other causes too; those fail the second order the same way.
func (c *Client) newOrder(ctx context.Context, order acme.Order, out io.Writer) (acme.Order, error) {
	o, err := c.acme.NewOrder(ctx, c.account, order)
	if err != nil && order.Replaces != "" {
		var prob acme.Problem
		if errors.As(err, &prob) {
			switch prob.Type {
			case acme.ProblemTypeAlreadyReplaced, acme.ProblemTypeMalformed, acme.ProblemTypeUnauthorized:
				if out != nil {
					fmt.Fprintf(out, "  CA rejected ARI replaces hint (%s); retrying without it\n", prob.Type)
				}
				order.Replaces = ""
				return c.acme.NewOrder(ctx, c.account, order)
			}
		}
	}
	return o, err
}

// ariReplaces returns the ARI identifier of the stored certificate only when
// its metadata ties that exact leaf to the account and directory issuing this
// order. Imported certificates and certificates from a different issuer cannot
// be claimed as replacements by the current account. If provenance or the
// certificate is missing, the new order is sent without the hint.
func ariReplaces(store *storage.Store, name, accountName, directory string, out io.Writer) string {
	meta, err := store.LoadCertMeta(name)
	if err != nil || meta.IssuerType != "acme" || meta.Account == "" ||
		meta.Account != accountName || meta.Directory != directory {
		return ""
	}
	raw, err := os.ReadFile(store.CertPaths(name).Cert)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(leaf.AuthorityKeyId) == 0 || meta.SerialNumber != leaf.SerialNumber.String() {
		return ""
	}
	id, err := acme.ARIUniqueIdentifier(leaf)
	if err != nil {
		return ""
	}
	fmt.Fprintln(out, "  replacing the existing certificate (ARI)")
	return id
}

func makeCSR(key crypto.Signer, names []string) ([]byte, error) {
	tmpl := &x509.CertificateRequest{}
	// RFC 5280 ub-common-name limits CN to 64 octets; subdomains of 62-char
	// Tor v3 .onion addresses exceed that limit and rely on SAN DNSNames.
	if len(names) > 0 && len(names[0]) <= 64 {
		tmpl.Subject = pkix.Name{CommonName: names[0]}
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, name)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

func distinctOnionRoots(names []string) ([]string, error) {
	var roots []string
	seen := map[string]bool{}
	for _, name := range names {
		if !onion.IsOnionName(name) {
			continue
		}
		root, err := onion.Root(name)
		if err != nil {
			return nil, err
		}
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	return roots, nil
}

func loadOnionKeys(ctx context.Context, spec *config.OnionSpec) (map[string]*onion.Key, error) {
	keys := map[string]*onion.Key{}
	for _, dir := range spec.HSDirs {
		k, err := onion.LoadFromHSDir(dir)
		if err != nil {
			return nil, err
		}
		keys[k.Address()] = k
	}
	for _, sk := range spec.SecretKeys {
		k, err := onion.LoadFromSecretSource(ctx, secrets.Source{
			File:              sk.File,
			Value:             sk.Value,
			Env:               sk.Env,
			Command:           sk.Command,
			SystemdCredential: sk.SystemdCredential,
		})
		if err != nil {
			return nil, err
		}
		keys[k.Address()] = k
	}
	return keys, nil
}

func finalizeOrder(
	ctx context.Context,
	c *Client,
	order acme.Order,
	csrDER []byte,
	onionRoots []string,
	onionKeys map[string]*onion.Key,
	onionSpec *config.OnionSpec,
	out io.Writer,
) (acme.Order, error) {
	if len(onionRoots) == 0 {
		return c.acme.FinalizeOrder(ctx, c.account, order, csrDER)
	}

	dir, _ := c.acme.GetDirectory(ctx)
	explicitCAA := onionSpec != nil && len(onionSpec.CAA) > 0
	requireInBand := dir.Meta.RequiresInBandOnionCAA()

	if requireInBand || explicitCAA {
		onionCAA, err := buildInBandOnionCAA(onionRoots, onionKeys, onionSpec, time.Now())
		if err != nil {
			return order, err
		}
		fmt.Fprintf(out, "  sending signed in-band onionCAA for %d .onion service(s)\n", len(onionCAA))
		return c.acme.FinalizeOrderWithOnionCAA(ctx, c.account, order, csrDER, onionCAA)
	}

	finalized, err := c.acme.FinalizeOrder(ctx, c.account, order, csrDER)
	if err == nil {
		return finalized, nil
	}
	var prob acme.Problem
	if errors.As(err, &prob) && prob.Type == acme.ProblemTypeOnionCAARequired {
		if len(onionKeys) > 0 {
			onionCAA, buildErr := buildInBandOnionCAA(onionRoots, onionKeys, onionSpec, time.Now())
			if buildErr == nil {
				fmt.Fprintf(out, "  CA requested in-band onionCAA; retrying finalize for %d .onion service(s)\n", len(onionCAA))
				return c.acme.FinalizeOrderWithOnionCAA(ctx, c.account, order, csrDER, onionCAA)
			}
		}
		return finalized, fmt.Errorf("%w (CA requires in-band onionCAA; configure an onion block with hs-dir or secret-key so gibcert can sign it)", err)
	}
	return finalized, err
}

func buildInBandOnionCAA(
	roots []string,
	keys map[string]*onion.Key,
	spec *config.OnionSpec,
	now time.Time,
) (map[string]acme.OnionCAA, error) {
	var records []onion.CAARecord
	if spec != nil && len(spec.CAA) > 0 {
		records = make([]onion.CAARecord, len(spec.CAA))
		for i, r := range spec.CAA {
			records[i] = onion.CAARecord{Flags: r.Flags, Tag: r.Tag, Value: r.Value}
		}
	}
	expiry := now.UTC().Add(onion.DefaultInBandCAALifetime)
	out := make(map[string]acme.OnionCAA, len(roots))
	for _, root := range roots {
		key := keys[root]
		if key == nil {
			return nil, fmt.Errorf("in-band onionCAA required for %s, but no configured hidden service key matches it (add an onion block with hs-dir or secret-key)", root)
		}
		signed, err := onion.SignInBandCAA(key, records, expiry)
		if err != nil {
			return nil, fmt.Errorf("sign in-band onionCAA for %s: %w", root, err)
		}
		out[root] = acme.OnionCAA{
			CAA:       signed.CAA,
			Expiry:    signed.Expiry,
			Signature: signed.Signature,
		}
	}
	return out, nil
}
