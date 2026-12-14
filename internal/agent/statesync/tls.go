/*
Copyright 2026 Tessarac, LLC.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package statesync

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// Credentials are this node's certificate and the CA its peers' certificates
// must chain to. Both are read on every handshake, so a renewed certificate
// or a rotated CA applies without a restart.
type Credentials struct {
	// Certificate returns this node's certificate, whose only DNS SAN is
	// the node's name, with its key.
	Certificate func() (*tls.Certificate, error)
	// Roots returns the CA pool peers' certificates must chain to.
	Roots func() *x509.CertPool
}

func (c Credentials) valid() error {
	if c.Certificate == nil || c.Roots == nil {
		return errors.New("credentials need a certificate and a CA pool")
	}
	return nil
}

var (
	errNoPeerCert  = errors.New("the peer sent no certificate")
	errOneSAN      = errors.New("a node certificate must name exactly one DNS name and nothing else")
	errNotAllowed  = errors.New("node is not allowed to sync with this gateway")
	errWrongServer = errors.New("the server's certificate names another node")
)

// PeerNode returns the node a certificate names: its only DNS SAN. A
// certificate with several names, or with IP, email or URI names, is
// refused, so one certificate can never speak for two nodes.
func PeerNode(cert *x509.Certificate) (string, error) {
	if len(cert.DNSNames) != 1 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 || cert.DNSNames[0] == "" {
		return "", errOneSAN
	}
	return cert.DNSNames[0], nil
}

// serverTLS accepts only TLS 1.3 clients whose certificate chains to the
// current CA and names a node allow accepts now. A certificate is the
// node's only if its one name is a DNS name: one that also carries an IP
// address, email or URI is refused (PeerNode).
func serverTLS(cred Credentials, allow func(node string) bool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{
				MinVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs:  cred.Roots(),
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return cred.Certificate()
				},
				// Go has verified the chain and the client usage when this
				// runs; what is left is whose certificate it is.
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errNoPeerCert
					}
					node, err := PeerNode(cs.PeerCertificates[0])
					if err != nil {
						return err
					}
					if !allow(node) {
						return fmt.Errorf("%w: %q", errNotAllowed, node)
					}
					return nil
				},
			}, nil
		},
	}
}

// clientTLS connects only to the named node, over TLS 1.3, presenting this
// node's certificate.
func clientTLS(cred Credentials, node string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: node,
		RootCAs:    cred.Roots(),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cred.Certificate()
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errNoPeerCert
			}
			got, err := PeerNode(cs.PeerCertificates[0])
			if err != nil {
				return err
			}
			if got != node {
				return fmt.Errorf("%w: %q, not %q", errWrongServer, got, node)
			}
			return nil
		},
	}
}
