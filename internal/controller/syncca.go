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

package controller

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

// The state sync CA signs each gateway a short-lived certificate for its
// node, which its peers require (design 2026-12-12, section 2, Design 4).
const (
	// caLifetime is how long a CA is valid; caRenewBefore is how long
	// before it expires a new one takes over, the old one trusted until it
	// expires, so no peer's certificate stops verifying mid-rotation.
	caLifetime    = 365 * 24 * time.Hour
	caRenewBefore = 30 * 24 * time.Hour
	// certLifetime is how long a gateway's certificate is valid;
	// certRenewBefore is how long before it expires it is signed again.
	certLifetime    = 24 * time.Hour
	certRenewBefore = 8 * time.Hour
	// caPromoteAfter is how long a new CA is only trusted, shipped in every
	// gateway's bundle beside the one that signs, counted from the first
	// pass that wrote that bundle to every gateway's assignment, before it
	// signs. Agents apply their pod's bundle on the watch event its write
	// causes, in seconds; this leaves room for an agent restarting
	// (AgentRestartGrace), so no gateway is handed a certificate its peers
	// cannot verify yet. The old CA stays good for caRenewBefore, far
	// longer.
	caPromoteAfter = 10 * time.Minute
	// caForceBefore is how long before the signing CA expires a pending
	// next CA signs whether or not a pass recorded that every gateway has
	// it: waiting longer would let every certificate die with the old CA.
	// Rotation starts caRenewBefore (30 days) ahead, so this is reached
	// only when shipping it failed for over three weeks.
	caForceBefore = 7 * 24 * time.Hour
	// caStalledAfter is how long a next CA may wait to sign before the
	// controller warns: normally caPromoteAfter and a pass or two.
	caStalledAfter = time.Hour
	// caClockSkew is how far in the future a recorded next.shipped-at may
	// be, for clocks between controller replicas; one further ahead is
	// not believed (it would hold the promotion off until then).
	caClockSkew = 5 * time.Minute
)

// shippedTime reads next.shipped-at: when a pass first gave every gateway
// the next CA, and whether that is a time to believe.
func shippedTime(raw []byte, now time.Time) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, string(raw))
	if err != nil || at.After(now.Add(caClockSkew)) {
		return time.Time{}, false
	}
	return at, true
}

// Keys of the CA Secret.
const (
	caCertKey     = "ca.crt"
	caKeyKey      = "ca.key"
	caPreviousKey = "previous.crt"
	// The CA that takes over next, trusted but not signing yet, and when
	// a pass first wrote a bundle holding it to every gateway (RFC 3339;
	// absent until one has): it signs caPromoteAfter after that.
	caNextCertKey = "next.crt"
	caNextKeyKey  = "next.key"
	caShippedKey  = "next.shipped-at"
)

// syncCA is the state sync CA: its certificate and key, and the bundle
// peers trust (it and, while a rotation settles, the one before).
type syncCA struct {
	cert   *x509.Certificate
	key    crypto.Signer
	bundle string
	// next is the CA shipped in the bundle that does not sign yet, and
	// shipped whether a pass has written that bundle to every gateway.
	next    *x509.Certificate
	shipped bool
}

// stateSyncCA reads the CA from its Secret, creating it the first time and
// rotating it when it nears expiry.
func (r *Reconciler) stateSyncCA(ctx context.Context, now time.Time) (*syncCA, error) {
	reader := r.CAReader
	if reader == nil {
		reader = r.Client
	}
	key := client.ObjectKey{Namespace: r.Namespace, Name: r.CASecret}
	var s corev1.Secret
	err := reader.Get(ctx, key, &s)
	switch {
	case apierrors.IsNotFound(err):
		cert, k, err := newCA(now)
		if err != nil {
			return nil, err
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.CASecret, Labels: map[string]string{"app.kubernetes.io/name": "natterjack", "app.kubernetes.io/component": "statesync-ca"}},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{caCertKey: cert, caKeyKey: k},
		}
		if err := r.Client.Create(ctx, &s); err != nil {
			return nil, fmt.Errorf("create the state sync CA secret %s: %w", key, err)
		}
		r.Recorder.Eventf(&s, nil, corev1.EventTypeNormal, "StateSyncCACreated", "CreateCA", "created the state sync CA, valid until %s", now.Add(caLifetime).UTC().Format(time.RFC3339))
	case err != nil:
		return nil, fmt.Errorf("read the state sync CA secret %s: %w", key, err)
	}
	ca, err := parseCA(s.Data[caCertKey], s.Data[caKeyKey])
	if err == nil && !now.Before(ca.cert.NotAfter) {
		err = fmt.Errorf("it expired at %s", ca.cert.NotAfter.UTC().Format(time.RFC3339))
	}
	if err != nil {
		// A CA that cannot be used (or expired: the controller was away
		// through its renewal window) is replaced at once: every gateway's
		// certificate is signed again this pass, and peers trust the new
		// CA as soon as their bundle has it.
		r.Recorder.Eventf(&s, nil, corev1.EventTypeWarning, "StateSyncCAReplaced", "ReplaceCA", "the state sync CA in %s cannot be used (%v); replacing it", key, err)
		ca = &syncCA{cert: &x509.Certificate{}}
	}
	next, nextErr := parseCA(s.Data[caNextCertKey], s.Data[caNextKeyKey])
	if nextErr != nil || !now.Before(next.cert.NotAfter) {
		next = nil
	}
	shippedAt, shipped := shippedTime(s.Data[caShippedKey], now)
	if len(s.Data[caShippedKey]) > 0 && !shipped && next != nil {
		// Not a time, or one in the future: as if never recorded, and
		// caShipped writes it again.
		r.Recorder.Eventf(&s, nil, corev1.EventTypeWarning, "StateSyncCAShippedAtInvalid", "RotateCA", "%s in %s is not an RFC 3339 time up to now (%q): it is recorded again once every gateway has the next CA", caShippedKey, key, string(s.Data[caShippedKey]))
	}
	// The next CA's age: newCA dates a CA a minute back.
	nextAged := next != nil && !now.Before(next.cert.NotBefore.Add(time.Minute+caPromoteAfter))
	switch {
	case ca.cert.Raw == nil && next != nil:
		// The signing CA cannot be used, but the next one, which gateways
		// may already trust, can: it signs now.
		s.Data = map[string][]byte{caCertKey: s.Data[caNextCertKey], caKeyKey: s.Data[caNextKeyKey]}
		if err := r.Client.Update(ctx, &s); err != nil {
			return nil, fmt.Errorf("replace the state sync CA in %s with the next one: %w", key, err)
		}
		ca, next = next, nil
	case ca.cert.Raw == nil:
		// Nothing usable signs: the replacement signs at once, as there is
		// no trusted CA whose certificates it would cut off.
		cert, k, err := newCA(now)
		if err != nil {
			return nil, err
		}
		s.Data = map[string][]byte{caCertKey: cert, caKeyKey: k}
		if err := r.Client.Update(ctx, &s); err != nil {
			return nil, fmt.Errorf("replace the state sync CA in %s: %w", key, err)
		}
		if ca, err = parseCA(cert, k); err != nil {
			return nil, err
		}
	case next != nil && shipped && !now.Before(shippedAt.Add(caPromoteAfter)):
		// Every gateway has had the new CA in its bundle for
		// caPromoteAfter: it signs now, the old one trusted until it
		// expires.
		s.Data = map[string][]byte{caCertKey: s.Data[caNextCertKey], caKeyKey: s.Data[caNextKeyKey], caPreviousKey: s.Data[caCertKey]}
		if err := r.Client.Update(ctx, &s); err != nil {
			return nil, fmt.Errorf("rotate the state sync CA in %s: %w", key, err)
		}
		r.Recorder.Eventf(&s, nil, corev1.EventTypeNormal, "StateSyncCARotated", "RotateCA", "the new state sync CA signs from now on; the previous one is trusted until it expires at %s", ca.cert.NotAfter.UTC().Format(time.RFC3339))
		ca, next = next, nil
	case next != nil && nextAged && ca.cert.Raw != nil && now.Add(caForceBefore).After(ca.cert.NotAfter):
		// The signing CA expires within caForceBefore and the next one,
		// in the bundles for at least caPromoteAfter, has not signed by the
		// usual way (whatever next.shipped-at says): it signs now, before
		// every certificate dies with the old CA. A gateway that did not
		// get the bundle is refused by its peers until its next pass.
		s.Data = map[string][]byte{caCertKey: s.Data[caNextCertKey], caKeyKey: s.Data[caNextKeyKey], caPreviousKey: s.Data[caCertKey]}
		if err := r.Client.Update(ctx, &s); err != nil {
			return nil, fmt.Errorf("rotate the state sync CA in %s: %w", key, err)
		}
		r.Recorder.Eventf(&s, nil, corev1.EventTypeWarning, "StateSyncCAPromotedEarly", "RotateCA", "the next state sync CA signs from now on although no pass has recorded, %s ago, every gateway having it: the signing CA expires at %s", caPromoteAfter, ca.cert.NotAfter.UTC().Format(time.RFC3339))
		ca, next = next, nil
	case next == nil && now.Add(caRenewBefore).After(ca.cert.NotAfter):
		// Near expiry: a new CA is shipped first, in every bundle, and
		// signs only once every gateway trusts it (caPromoteAfter).
		cert, k, err := newCA(now)
		if err != nil {
			return nil, err
		}
		s.Data[caNextCertKey], s.Data[caNextKeyKey] = cert, k
		delete(s.Data, caShippedKey)
		shipped = false
		// Optimistic: a conflict means another replica started it first.
		if err := r.Client.Update(ctx, &s); err != nil {
			return nil, fmt.Errorf("start rotating the state sync CA in %s: %w", key, err)
		}
		r.Recorder.Eventf(&s, nil, corev1.EventTypeNormal, "StateSyncCARotating", "RotateCA", "made a new state sync CA; it goes into every gateway's bundle now, and signs %s after every gateway has been given it", caPromoteAfter)
		if next, err = parseCA(cert, k); err != nil {
			return nil, err
		}
	}
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	pending := time.Duration(0)
	if next != nil {
		bundle += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.cert.Raw}))
		ca.next, ca.shipped = next.cert, shipped
		// newCA dates a CA a minute back.
		pending = max(now.Sub(next.cert.NotBefore.Add(time.Minute)), 0)
		if pending >= caStalledAfter {
			r.mu.Lock()
			first := r.caStalled != next.cert.SerialNumber.String()
			r.caStalled = next.cert.SerialNumber.String()
			r.mu.Unlock()
			if first {
				r.Recorder.Eventf(&s, nil, corev1.EventTypeWarning, "StateSyncCARotationStalled", "RotateCA", "the next state sync CA has waited %s to sign (it signs %s after a pass gives every gateway its bundle, and in any case %s before the signing CA expires at %s)", pending.Round(time.Minute), caPromoteAfter, caForceBefore, ca.cert.NotAfter.UTC().Format(time.RFC3339))
			}
		}
	}
	caRotationPending.Set(pending.Seconds())
	if prev, err := parseCert(s.Data[caPreviousKey]); err == nil && now.Before(prev.NotAfter) {
		bundle += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: prev.Raw}))
	}
	ca.bundle = bundle
	return ca, nil
}

func randomSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial number: %w", err)
	}
	return n, nil
}

// newCA makes a CA certificate and key, PEM.
func newCA(now time.Time) (cert, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate the state sync CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "natterjack state sync CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(caLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		// It signs only leaves.
		MaxPathLenZero: true,
		KeyUsage:       x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		return nil, nil, fmt.Errorf("sign the state sync CA: %w", err)
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, nil, fmt.Errorf("encode the state sync CA key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), nil
}

func parseCert(p []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(p)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return c, nil
}

func parseCA(certPEM, keyPEM []byte) (*syncCA, error) {
	cert, err := parseCert(certPEM)
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, errors.New("CA key: no PEM key")
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CA key: %w", err)
	}
	if !k.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("the CA key does not match its certificate")
	}
	if !cert.IsCA {
		return nil, errors.New("the CA certificate is not a CA")
	}
	return &syncCA{cert: cert, key: k}, nil
}

// certFor returns the certificate a gateway on node should carry, base64
// DER: have, when it is still good (issued by this CA for this node and for
// the key in csr, and not near expiry), or a new one for csr. A request
// that is not signed by its own key, or not for an ECDSA or Ed25519 key, is
// refused.
func (ca *syncCA) certFor(have string, csr []byte, node string, now time.Time) (string, error) {
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return "", fmt.Errorf("certificate request: %w", err)
	}
	if err := req.CheckSignature(); err != nil {
		return "", fmt.Errorf("certificate request signature: %w", err)
	}
	switch k := req.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return "", errors.New("certificate request for an ECDSA key on a curve other than P-256 or P-384")
		}
	default:
		return "", fmt.Errorf("certificate request for a %T key; want ECDSA", req.PublicKey)
	}
	if ca.good(have, req.RawSubjectPublicKeyInfo, node, now) {
		return have, nil
	}
	serial, err := randomSerial()
	if err != nil {
		return "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: node},
		DNSNames:     []string{node},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     minTime(now.Add(certLifetime), ca.cert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, req.PublicKey, ca.key)
	if err != nil {
		return "", fmt.Errorf("sign the certificate for node %s: %w", node, err)
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// good reports whether have is a certificate this CA issued for node and
// the key spki, with more than certRenewBefore left.
func (ca *syncCA) good(have string, spki []byte, node string, now time.Time) bool {
	der, err := base64.StdEncoding.DecodeString(have)
	if err != nil || len(der) == 0 {
		return false
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	// A certificate as long-lived as the CA allows is kept even near its
	// end: signing it again could not extend it, and would rewrite every
	// gateway's pod every pass until the CA is replaced.
	return c.CheckSignatureFrom(ca.cert) == nil && bytes.Equal(c.RawSubjectPublicKeyInfo, spki) &&
		len(c.DNSNames) == 1 && c.DNSNames[0] == node && len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs) == 0 &&
		(now.Add(certRenewBefore).Before(c.NotAfter) || !c.NotAfter.Before(ca.cert.NotAfter) && now.Before(c.NotAfter))
}

// signAgents gives every gateway of a pool with stateSync its certificate
// and the CA bundle, from the request its agent published. A gateway that
// has published none yet gets the bundle alone; its peers refuse it until
// it has a certificate.
func (r *Reconciler) signAgents(ctx context.Context, plan Plan, agents map[string]*corev1.Pod, now time.Time) (*syncCA, error) {
	// Set again below when the CA is read; 0 when it is not, or nothing
	// syncs.
	caRotationPending.Set(0)
	need := false
	for _, w := range plan.Agents {
		if w.Gateway.StateSync != nil {
			need = true
		}
	}
	if !need || r.CASecret == "" {
		return nil, nil
	}
	ca, caErr := r.stateSyncCA(ctx, now)
	var errs []error
	if caErr != nil {
		errs = append(errs, caErr)
	}
	for name, w := range plan.Agents {
		pod := agents[name]
		if w.Gateway.StateSync == nil || pod == nil {
			continue
		}
		// What the pod has stays when nothing better can be made: a CA
		// that cannot be read this pass must not cut the gateways off.
		w.SyncCert, w.SyncCA = pod.Annotations[v1.AnnotationStateSyncCert], pod.Annotations[v1.AnnotationStateSyncCA]
		if ca != nil {
			w.SyncCA = ca.bundle
			if csr := v1.StateSyncCSR(pod); csr != nil {
				cert, err := ca.certFor(w.SyncCert, csr, pod.Spec.NodeName, now)
				if err != nil {
					errs = append(errs, fmt.Errorf("state sync certificate for agent pod %s: %w", name, err))
				} else {
					w.SyncCert = cert
				}
			}
		}
		plan.Agents[name] = w
	}
	return ca, errors.Join(errs...)
}

// caShipped records, the first time a pass wrote the bundle holding the
// next CA to every gateway's assignment, when that was: the next CA signs
// caPromoteAfter later. A pass with any gateway not written records
// nothing.
func (r *Reconciler) caShipped(ctx context.Context, ca *syncCA, now time.Time) error {
	if ca == nil || ca.next == nil || ca.shipped {
		return nil
	}
	reader := r.CAReader
	if reader == nil {
		reader = r.Client
	}
	key := client.ObjectKey{Namespace: r.Namespace, Name: r.CASecret}
	var s corev1.Secret
	if err := reader.Get(ctx, key, &s); err != nil {
		return fmt.Errorf("read the state sync CA secret %s: %w", key, err)
	}
	// Rotated or promoted meanwhile, or recorded already: nothing to do.
	next, perr := parseCert(s.Data[caNextCertKey])
	_, recorded := shippedTime(s.Data[caShippedKey], now)
	if perr != nil || !bytes.Equal(next.Raw, ca.next.Raw) || recorded {
		return nil //nolint:nilerr // a next CA that is gone or changed is not an error here
	}
	s.Data[caShippedKey] = []byte(now.UTC().Format(time.RFC3339))
	if err := r.Client.Update(ctx, &s); err != nil {
		return fmt.Errorf("record that every gateway has the next state sync CA in %s: %w", key, err)
	}
	return nil
}
