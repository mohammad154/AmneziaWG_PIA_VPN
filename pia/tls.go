// SPDX-License-Identifier: MIT

package pia

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
)

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

func pinnedRegistrationTLS(roots *x509.CertPool, name string) *tls.Config {
	return &tls.Config{
		ServerName: name, // Still send the catalog hostname in SNI to the selected IP.
		MinVersion: tls.VersionTLS12,
		// This replaces Go's built-in verifier, never bypasses verification.
		// PIA's original client supports exact CommonName matching on legacy
		// certificates with no SAN; Go's VerifyHostname never does. This
		// mandatory callback runs on every handshake and checks the entire
		// chain with only the supplied PIA CA, then checks the expected name.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || roots == nil || !certName.MatchString(name) {
				return &tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: errors.New("missing PIA certificate or verification parameters")}
			}
			leaf := state.PeerCertificates[0]
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, err := leaf.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return &tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: err}
			}
			err = leaf.VerifyHostname(name)
			if err == nil {
				return nil
			}
			for _, extension := range leaf.Extensions {
				if extension.Id.Equal(oidSubjectAltName) {
					// Never let CommonName override an existing SAN.
					return &tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: err}
				}
			}
			if strings.EqualFold(leaf.Subject.CommonName, name) {
				return nil
			}
			return &tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: err}
		},
	}
}
