// Copyright 2020 Matthew Holt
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

package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Certificate represents a certificate chain, which we usually refer
// to as "a certificate" because in practice an end-entity certificate
// is seldom useful/practical without a chain. This structure can be
// JSON-encoded and stored alongside the certificate chain to preserve
// potentially-useful metadata.
type Certificate struct {
	// The certificate resource URL as provisioned by
	// the ACME server. Some ACME servers may split
	// the chain into multiple URLs that are Linked
	// together, in which case this URL represents the
	// starting point.
	URL string `json:"url"`

	// The PEM-encoded certificate chain, end-entity first.
	// It is excluded from JSON marshalling since the
	// chain is usually stored in its own file.
	ChainPEM []byte `json:"-"`

	// Properties is the serialized CertificatePropertyList the CA sent with
	// this chain, if any (draft-ietf-tls-trust-anchor-ids-08 section 7). It
	// tells a TLS server which clients to send the chain to. It is kept as
	// received because the server interprets it, including any property
	// defined later.
	Properties []byte `json:"-"`

	// OptionalAlternates lists additional chain URLs that may only become
	// available later, e.g. landmark-relative Merkle Tree Certificates.
	// Use [Client.GetSingleCertificateChain] with the issuing account to fetch
	// them separately, without delaying deployment of the initial chain.
	OptionalAlternates []string `json:"optional_alternates,omitempty"`

	// For convenience, the directory URL of the ACME CA that
	// issued this certificate. This field is not part of the
	// ACME spec, but it can be useful to save this along with
	// the certificate for restoring a lost ACME client config.
	CA string `json:"ca,omitempty"`

	// The location of the account that obtained the certificate.
	// This field is not part of the ACME spec, but it can be
	// useful for management; for example, ARI recommends that
	// servers enforce that the same account be used to indicate
	// a replacement as was used to obtain the original cert.
	// This field is set even when ARI is not enabled, for
	// reference/troubleshooting purposes.
	Account string `json:"account,omitempty"`

	// When to renew the certificate, and related info, as
	// prescribed by ARI.
	RenewalInfo *RenewalInfo `json:"renewal_info,omitempty"`
}

// CertificatePendingError indicates that the CA accepted a request for a
// certificate but the chain is not yet available (HTTP 202).
type CertificatePendingError struct {
	URL string
	// RetryAfter is the earliest suggested time to request the URL again.
	// It is zero if the CA provided no usable Retry-After header.
	RetryAfter time.Time
}

func (e *CertificatePendingError) Error() string {
	return fmt.Sprintf("certificate at %s is not yet available", e.URL)
}

const (
	pemChain               = "application/pem-certificate-chain"
	pemChainWithProperties = "application/pem-certificate-chain-with-properties"
)

// GetCertificateChain downloads the chain at certURL and its ordinary
// alternates after an order is finalized. Optional alternates are returned
// as URLs only. Requesting one before it is available returns a
// *[CertificatePendingError] without waiting or polling.
//
// "To download the issued certificate, the client simply sends a POST-
// as-GET request to the certificate URL."
//
// "The server MAY provide one or more link relation header fields
// [RFC8288] with relation 'alternate'.  Each such field SHOULD express
// an alternative certificate chain starting with the same end-entity
// certificate.  This can be used to express paths to various trust
// anchors.  Clients can fetch these alternates and use their own
// heuristics to decide which is optimal." §7.4.2
func (c *Client) GetCertificateChain(ctx context.Context, account Account, certURL string) ([]Certificate, error) {
	return c.getCertificateChain(ctx, account, certURL, true, true)
}

// GetSingleCertificateChain downloads only the chain at certURL (and any
// rel="up" issuer certificates), without fetching ARI or following
// rel="alternate" links. Use this to fetch an optional alternate chain
// previously reported in Certificate.OptionalAlternates. Requesting one
// before it is available returns a *[CertificatePendingError] without
// waiting or polling.
func (c *Client) GetSingleCertificateChain(ctx context.Context, account Account, certURL string) (Certificate, error) {
	chains, err := c.getCertificateChain(ctx, account, certURL, false, false)
	if err != nil {
		return Certificate{}, err
	}
	return chains[0], nil
}

func (c *Client) getCertificateChain(ctx context.Context, account Account, certURL string, fetchARI, followAlternates bool) ([]Certificate, error) {
	if err := c.provision(ctx); err != nil {
		return nil, err
	}

	var chains []Certificate
	var leafARI *RenewalInfo

	addChain := func(certURL string, attachARI bool) (*http.Response, error) {
		// can't pool this buffer; bytes escape scope
		buf := new(bytes.Buffer)

		resp, err := c.httpPostJWS(ctx, account.PrivateKey, account.Location, certURL, nil, buf, pemChainWithProperties, pemChain)
		// An optional alternate may not exist yet. Check the status before
		// interpreting any response body (draft-ietf-plants-merkle-tree-certs-09
		// section 9.1).
		if resp != nil && resp.StatusCode == http.StatusAccepted {
			retry, _ := retryAfterTime(resp)
			return resp, &CertificatePendingError{URL: certURL, RetryAfter: retry}
		}
		if err != nil {
			return resp, err
		}

		certChain := Certificate{
			URL:      certURL,
			ChainPEM: buf.Bytes(),
			CA:       c.Directory,
			Account:  account.Location,
		}
		switch contentType := parseMediaType(resp); contentType {
		case pemChain:
		case pemChainWithProperties:
			block, rest := pem.Decode(certChain.ChainPEM)
			if block == nil || block.Type != "CERTIFICATE PROPERTIES" {
				return resp, fmt.Errorf("certificate chain does not start with its properties")
			}
			certChain.Properties, certChain.ChainPEM = block.Bytes, rest
		default:
			return resp, fmt.Errorf("unrecognized Content-Type from server: %s", contentType)
		}
		for _, link := range extractLinks(resp, "acme-optional-alternate") {
			if u, err := resp.Request.URL.Parse(link); err == nil {
				certChain.OptionalAlternates = append(certChain.OptionalAlternates, u.String())
			}
		}

		// attach renewal information once for the leaf certificate, if applicable (RFC 9773).
		// Skip rel="up" issuer certs and avoid redundant lookups across alternates.
		if fetchARI {
			if attachARI && c.dir.RenewalInfo != "" {
				certDERBlock, _ := pem.Decode(certChain.ChainPEM)
				if certDERBlock != nil && certDERBlock.Type == "CERTIFICATE" {
					leafCert, err := x509.ParseCertificate(certDERBlock.Bytes)
					if err != nil {
						return resp, fmt.Errorf("invalid first PEM block of chain: %v", err)
					}
					ari, err := c.GetRenewalInfo(ctx, leafCert)
					if err != nil {
						if c.Logger != nil {
							c.Logger.LogAttrs(ctx, slog.LevelError, "failed getting renewal information",
								slog.Any("error", err))
						}
					} else {
						leafARI = &ari
					}
				}
			}
			certChain.RenewalInfo = leafARI
		}

		chains = append(chains, certChain)

		// "For formats that can only express a single certificate, the server SHOULD
		// provide one or more "Link: rel="up"" header fields pointing to an
		// issuer or issuers so that ACME clients can build a certificate chain
		// as defined in TLS (see Section 4.4.2 of [RFC8446])." (end of §7.4.2)
		allUp := extractLinks(resp, "up")
		for _, upURL := range allUp {
			upCerts, err := c.getCertificateChain(ctx, account, upURL, false, false)
			if err != nil {
				return resp, fmt.Errorf("retrieving next certificate in chain: %s: %w", upURL, err)
			}
			for _, upCert := range upCerts {
				chains[len(chains)-1].ChainPEM = append(chains[len(chains)-1].ChainPEM, upCert.ChainPEM...)
			}
		}

		return resp, nil
	}

	// always add preferred/first certificate chain
	resp, err := addChain(certURL, true)
	if err != nil {
		return chains, err
	}

	if !followAlternates {
		return chains, nil
	}

	// "The server MAY provide one or more link relation header fields
	// [RFC8288] with relation 'alternate'.  Each such field SHOULD express
	// an alternative certificate chain starting with the same end-entity
	// certificate.  This can be used to express paths to various trust
	// anchors.  Clients can fetch these alternates and use their own
	// heuristics to decide which is optimal." §7.4.2
	alternates := extractLinks(resp, "alternate")
	for _, altURL := range alternates {
		lenBefore := len(chains)
		if _, err := addChain(altURL, false); err != nil {
			chains = chains[:lenBefore]
			if c.Logger != nil {
				c.Logger.LogAttrs(ctx, slog.LevelWarn, "skipping unavailable alternate certificate chain",
					slog.String("url", altURL),
					slog.Any("error", err))
			}
			continue
		}
	}

	return chains, nil
}

// RevokeCertificate revokes the given certificate. If the certificate key is not
// provided, then the account key is used instead. See §7.6.
func (c *Client) RevokeCertificate(ctx context.Context, account Account, cert *x509.Certificate, certKey crypto.Signer, reason int) error {
	if err := c.provision(ctx); err != nil {
		return err
	}

	body := struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}{
		Certificate: base64.RawURLEncoding.EncodeToString(cert.Raw),
		Reason:      reason,
	}

	// The account key is the documented default. Without this the nil signer
	// reaches jwsEncodeJSON, which calls key.Public() on it and panics.
	if certKey == nil {
		certKey = account.PrivateKey
	}
	if certKey == nil {
		return fmt.Errorf("no key to sign the revocation request with: neither a certificate key nor an account key was provided")
	}

	// "Revocation requests are different from other ACME requests in that
	// they can be signed with either an account key pair or the key pair in
	// the certificate." §7.6
	kid := ""
	if certKey == account.PrivateKey {
		kid = account.Location
	}

	_, err := c.httpPostJWS(ctx, certKey, kid, c.dir.RevokeCert, body, nil)
	return err
}

// Reasons for revoking a certificate, as defined
// by RFC 5280 §5.3.1.
// https://tools.ietf.org/html/rfc5280#section-5.3.1
const (
	ReasonUnspecified          = iota // 0
	ReasonKeyCompromise               // 1
	ReasonCACompromise                // 2
	ReasonAffiliationChanged          // 3
	ReasonSuperseded                  // 4
	ReasonCessationOfOperation        // 5
	ReasonCertificateHold             // 6
	_                                 // 7 (unused)
	ReasonRemoveFromCRL               // 8
	ReasonPrivilegeWithdrawn          // 9
	ReasonAACompromise                // 10
)
