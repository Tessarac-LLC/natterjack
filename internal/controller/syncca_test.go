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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/client-go/tools/events"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
	"github.com/Tessarac-LLC/natterjack/internal/cloud"
)

func csrFor(t *testing.T, node string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: node}, DNSNames: []string{node}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, base64.StdEncoding.EncodeToString(der)
}

// failingReader fails every read, as an API server that cannot be reached.
type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("connection refused")
}

// The controller makes the state sync CA the first time a pool needs it and
// signs each gateway a short-lived certificate for its own node and key,
// whatever names the request asks for; it signs again only for a new key or
// near expiry; it rotates the CA before it expires, trusting the old one
// until then; and a CA it cannot read leaves every certificate in place.
func TestStateSyncCertificates(t *testing.T) {
	h := newHarness(t, "certs")
	h.r.CASecret = "certs-ca"
	t.Cleanup(func() {
		_ = k8s.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "certs-ca"}})
	})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "certs"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	h.node("ct-1", "us-east-2a")
	h.agent("certs", "ct-1")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	pod := h.pod("agent-ct-1")
	if pod.Annotations[v1.AnnotationStateSyncCA] == "" || pod.Annotations[v1.AnnotationStateSyncCert] != "" {
		t.Fatalf("before any request: CA %q cert %q; want the bundle alone", pod.Annotations[v1.AnnotationStateSyncCA], pod.Annotations[v1.AnnotationStateSyncCert])
	}
	var g v1.Gateway
	if err := jsonUnmarshal(pod.Annotations[v1.AnnotationGateway], &g); err != nil || g.StateSync == nil {
		t.Fatalf("assignment %+v (%v); want state sync on", g, err)
	}
	// The agent asks, for a key, naming another node too: the certificate
	// names its own node and nothing else.
	key, csr := csrFor(t, "someone-else")
	publish := func(csr string) {
		t.Helper()
		p := h.pod("agent-ct-1")
		p.Status.Conditions = slices.DeleteFunc(p.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == v1.ConditionStateSyncCSR })
		p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionStateSyncCSR, Status: corev1.ConditionTrue, Message: csr})
		if err := k8s.Status().Update(h.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	publish(csr)
	h.reconcile()
	pod = h.pod("agent-ct-1")
	leaf := parseLeaf(t, pod.Annotations[v1.AnnotationStateSyncCert])
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "ct-1" || len(leaf.IPAddresses) != 0 || !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatalf("certificate names %v %v for key %v", leaf.DNSNames, leaf.IPAddresses, leaf.PublicKey)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > certLifetime+2*time.Minute {
		t.Fatalf("certificate lives %s; want about %s", life, certLifetime)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(pod.Annotations[v1.AnnotationStateSyncCA])) {
		t.Fatal("no CA in the bundle")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "ct-1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the certificate does not verify against the bundle: %v", err)
	}
	// Kept while good.
	first := pod.Annotations[v1.AnnotationStateSyncCert]
	h.reconcile()
	if h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert] != first {
		t.Fatal("a good certificate was signed again")
	}
	// Near its expiry: signed again.
	h.now = h.now.Add(certLifetime - certRenewBefore + time.Minute)
	h.reconcile()
	if h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert] == first {
		t.Fatal("a certificate near its expiry was not renewed")
	}
	// A new key (the agent restarted): a certificate for it.
	key2, csr2 := csrFor(t, "ct-1")
	publish(csr2)
	h.reconcile()
	if !key2.PublicKey.Equal(parseLeaf(t, h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert]).PublicKey) {
		t.Fatal("no certificate for the agent's new key")
	}
	// A request not signed by its key, or for another kind of key, is
	// refused and the certificate stays.
	before := h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert]
	raw, _ := base64.StdEncoding.DecodeString(csr2)
	raw[len(raw)-3] ^= 0xff
	publish(base64.StdEncoding.EncodeToString(raw))
	if _, err := h.r.Reconcile(h.ctx, request); err == nil || !strings.Contains(err.Error(), "certificate request") {
		t.Fatalf("a forged request: %v", err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"ct-1"}}, edKey)
	if err != nil {
		t.Fatal(err)
	}
	publish(base64.StdEncoding.EncodeToString(edCSR))
	if _, err := h.r.Reconcile(h.ctx, request); err == nil || !strings.Contains(err.Error(), "want ECDSA") {
		t.Fatalf("an Ed25519 request: %v", err)
	}
	if h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert] != before {
		t.Fatal("a refused request changed the certificate")
	}
	publish(csr2)
	h.reconcile()

	// The CA nears its expiry: a new one, the old one still trusted.
	var s corev1.Secret
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "certs-ca"}, &s); err != nil {
		t.Fatal(err)
	}
	oldCA := s.Data[caCertKey]
	h.now = h.now.Add(caLifetime - caRenewBefore + time.Hour)
	h.reconcile()
	// First the new CA ships in every bundle, beside the one that signs,
	// and nothing is signed by it: a peer that has not applied the new
	// bundle yet would refuse a certificate from it.
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "certs-ca"}, &s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data[caCertKey]) != string(oldCA) || len(s.Data[caNextCertKey]) == 0 {
		t.Fatal("the new CA signs in the pass it was made, before any gateway trusts it")
	}
	pod = h.pod("agent-ct-1")
	bundle := pod.Annotations[v1.AnnotationStateSyncCA]
	if n := strings.Count(bundle, "BEGIN CERTIFICATE"); n != 2 || !strings.Contains(bundle, string(s.Data[caNextCertKey])) || !strings.Contains(bundle, string(oldCA)) {
		t.Fatalf("bundle holds %d CAs before the switch; want the signing CA and the new one", n)
	}
	oldCert, err := parseCert(oldCA)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseLeaf(t, pod.Annotations[v1.AnnotationStateSyncCert]).CheckSignatureFrom(oldCert); err != nil {
		t.Fatalf("a certificate was signed by the new CA before every gateway trusted it: %v", err)
	}
	h.reconcile()
	if err := parseLeaf(t, h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert]).CheckSignatureFrom(oldCert); err != nil {
		t.Fatalf("a certificate was signed by the new CA before the promotion delay passed: %v", err)
	}
	// Then it signs, the old one trusted until it expires.
	h.now = h.now.Add(caPromoteAfter)
	h.reconcile()
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "certs-ca"}, &s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data[caCertKey]) == string(oldCA) || string(s.Data[caPreviousKey]) != string(oldCA) || len(s.Data[caNextCertKey]) != 0 {
		t.Fatal("the CA was not rotated, or the old one not kept")
	}
	pod = h.pod("agent-ct-1")
	if n := strings.Count(pod.Annotations[v1.AnnotationStateSyncCA], "BEGIN CERTIFICATE"); n != 2 {
		t.Fatalf("bundle holds %d CAs mid-rotation; want 2", n)
	}
	newCA, _ := pem.Decode(s.Data[caCertKey])
	caCert, err := x509.ParseCertificate(newCA.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseLeaf(t, pod.Annotations[v1.AnnotationStateSyncCert]).CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("the certificate was not signed again by the new CA: %v", err)
	}

	// The Secret is corrupted: a new CA replaces it, and the gateway gets a
	// certificate from it at once.
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "certs-ca"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data[caKeyKey] = []byte("not a key")
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "certs-ca"}, &s); err != nil {
		t.Fatal(err)
	}
	fresh, err := parseCA(s.Data[caCertKey], s.Data[caKeyKey])
	if err != nil {
		t.Fatalf("the corrupted CA was not replaced: %v", err)
	}
	if err := parseLeaf(t, h.pod("agent-ct-1").Annotations[v1.AnnotationStateSyncCert]).CheckSignatureFrom(fresh.cert); err != nil {
		t.Fatalf("the certificate was not signed again by the replacement CA: %v", err)
	}

	// The CA cannot be read: everything stays.
	have := h.pod("agent-ct-1").Annotations
	h.r.CAReader = failingReader{}
	if _, err := h.r.Reconcile(h.ctx, request); err == nil || !strings.Contains(err.Error(), "state sync CA") {
		t.Fatalf("an unreadable CA: %v", err)
	}
	now := h.pod("agent-ct-1").Annotations
	if now[v1.AnnotationStateSyncCert] != have[v1.AnnotationStateSyncCert] || now[v1.AnnotationStateSyncCA] != have[v1.AnnotationStateSyncCA] {
		t.Fatal("an unreadable CA removed the gateway's certificate or bundle")
	}
}

func parseLeaf(t *testing.T, b64 string) *x509.Certificate {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("certificate annotation %q: %v", b64, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

// Third review, 7: the next CA signs only caPromoteAfter after a pass gave
// every gateway the bundle holding it, not on a clock that ran while no
// pass could; and a signing CA that cannot be used gives way to a next one
// gateways already trust, not to a fresh one.
func TestStateSyncCAPromotion(t *testing.T) {
	h := newHarness(t, "promote")
	h.r.CASecret = "promote-ca"
	t.Cleanup(func() {
		_ = k8s.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "promote-ca"}})
	})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: "promote"}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	h.node("pr-1", "us-east-2a")
	h.agent("promote", "pr-1")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	secret := func() corev1.Secret {
		t.Helper()
		var s corev1.Secret
		if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: "promote-ca"}, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// A next CA made long ago that no pass has shipped (every pass failed
	// since): it is shipped now and signs only caPromoteAfter later.
	s := secret()
	oldCA := s.Data[caCertKey]
	cert, k, err := newCA(h.now)
	if err != nil {
		t.Fatal(err)
	}
	s.Data[caNextCertKey], s.Data[caNextKeyKey] = cert, k
	s.Data["next.promote-after"] = []byte(h.now.Add(-time.Hour).UTC().Format(time.RFC3339))
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	h.reconcile()
	if s = secret(); string(s.Data[caCertKey]) != string(oldCA) {
		t.Fatal("the next CA signed in the pass that first gave it to the gateways")
	}
	if !strings.Contains(h.pod("agent-pr-1").Annotations[v1.AnnotationStateSyncCA], string(cert)) {
		t.Fatal("the next CA is not in the gateway's bundle")
	}
	h.now = h.now.Add(caPromoteAfter - time.Minute)
	h.reconcile()
	if s = secret(); string(s.Data[caCertKey]) != string(oldCA) {
		t.Fatal("the next CA signed before caPromoteAfter had passed since it was shipped")
	}
	h.now = h.now.Add(2 * time.Minute)
	h.reconcile()
	if s = secret(); string(s.Data[caCertKey]) != string(cert) {
		t.Fatal("the next CA did not sign caPromoteAfter after it was shipped")
	}

	// A next CA is pending and the signing one becomes unusable: the next
	// one signs, as gateways may trust it already.
	cert2, k2, err := newCA(h.now)
	if err != nil {
		t.Fatal(err)
	}
	s = secret()
	s.Data[caNextCertKey], s.Data[caNextKeyKey] = cert2, k2
	s.Data[caKeyKey] = []byte("not a key")
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if s = secret(); string(s.Data[caCertKey]) != string(cert2) {
		t.Fatal("an unusable CA was replaced by a fresh one, not by the next one gateways trust")
	}
}

// caScene is a state sync pool with one gateway and its CA, for the
// rotation tests.
func caScene(t *testing.T, name string) (*harness, func() corev1.Secret) {
	t.Helper()
	h := newHarness(t, name)
	h.r.CASecret = name + "-ca"
	t.Cleanup(func() {
		_ = k8s.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name + "-ca"}})
	})
	h.create(&v1.EgressPool{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1.EgressPoolSpec{StateSync: v1.StateSyncEnabled}})
	h.node(name+"-n1", "us-east-2a")
	h.agent(name, name+"-n1")
	h.cloud.slots["eni-1"] = &cloud.Slot{ID: "eni-1", Zone: "us-east-2a", PublicIP: "203.0.113.1", MAC: "02:00:00:00:00:01", PrivateIP: "10.0.0.5", SubnetCIDR: "10.0.0.0/24", Tags: map[string]string{}}
	h.reconcile()
	return h, func() corev1.Secret {
		t.Helper()
		var s corev1.Secret
		if err := k8s.Get(h.ctx, client.ObjectKey{Namespace: ns, Name: name + "-ca"}, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// publishCSR sets the agent pod's certificate request condition.
func publishCSR(t *testing.T, h *harness, pod, csr string) {
	t.Helper()
	p := h.pod(pod)
	p.Status.Conditions = slices.DeleteFunc(p.Status.Conditions, func(c corev1.PodCondition) bool { return c.Type == v1.ConditionStateSyncCSR })
	p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: v1.ConditionStateSyncCSR, Status: corev1.ConditionTrue, Message: csr})
	if err := k8s.Status().Update(h.ctx, p); err != nil {
		t.Fatal(err)
	}
}

// pendNext stores a next CA in the Secret, with shippedAt as its
// next.shipped-at ("" for none), and returns it.
func pendNext(t *testing.T, h *harness, s corev1.Secret, shippedAt string) []byte {
	t.Helper()
	cert, k, err := newCA(h.now)
	if err != nil {
		t.Fatal(err)
	}
	s.Data[caNextCertKey], s.Data[caNextKeyKey] = cert, k
	delete(s.Data, caShippedKey)
	if shippedAt != "" {
		s.Data[caShippedKey] = []byte(shippedAt)
	}
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	return cert
}

// Fourth review, F1: a next.shipped-at that is not a time is recorded
// again, with a Warning, instead of blocking the rotation for ever.
func TestStateSyncCACorruptShippedAtIsRepaired(t *testing.T) {
	h, secret := caScene(t, "cacorrupt")
	cert := pendNext(t, h, secret(), "garbage")
	h.reconcile()
	if got := string(secret().Data[caShippedKey]); got == "garbage" {
		t.Fatalf("next.shipped-at %q was not recorded again", got)
	}
	if drainEvents(h.r.Recorder.(*events.FakeRecorder), "StateSyncCAShippedAtInvalid") == 0 {
		t.Fatal("no Warning for the corrupt next.shipped-at")
	}
	h.now = h.now.Add(caPromoteAfter + time.Minute)
	h.reconcile()
	if got := secret().Data[caCertKey]; string(got) != string(cert) {
		t.Fatal("the next CA never signs after a corrupt next.shipped-at")
	}
}

// Fourth review, F2: one gateway whose certificate request is refused got
// the bundle all the same: it does not hold the rotation up.
func TestStateSyncCABadRequestDoesNotBlockRotation(t *testing.T) {
	h, secret := caScene(t, "cabadcsr")
	publishCSR(t, h, "agent-cabadcsr-n1", base64.StdEncoding.EncodeToString([]byte("not a request")))
	cert := pendNext(t, h, secret(), "")
	if _, err := h.r.Reconcile(h.ctx, request); err == nil || !strings.Contains(err.Error(), "certificate request") {
		t.Fatalf("a refused request: %v", err)
	}
	if !strings.Contains(h.pod("agent-cabadcsr-n1").Annotations[v1.AnnotationStateSyncCA], string(cert)) {
		t.Fatal("the gateway with a refused request did not get the bundle")
	}
	if len(secret().Data[caShippedKey]) == 0 {
		t.Fatal("a refused certificate request kept the next CA from being recorded as shipped")
	}
	h.now = h.now.Add(caPromoteAfter + time.Minute)
	_, _ = h.r.Reconcile(h.ctx, request)
	if got := secret().Data[caCertKey]; string(got) != string(cert) {
		t.Fatal("one refused certificate request blocked the rotation")
	}
}

// Fourth review, F3: a next CA never recorded as shipped signs anyway
// caForceBefore before the signing CA expires, with a Warning; a rotation
// stalled for caStalledAfter is warned about and measured.
func TestStateSyncCABeforeExpiry(t *testing.T) {
	h, secret := caScene(t, "caexpiry")
	_, csr := csrFor(t, "caexpiry-n1")
	publishCSR(t, h, "agent-caexpiry-n1", csr)
	h.reconcile()
	s := secret()
	old, err := parseCert(s.Data[caCertKey])
	if err != nil {
		t.Fatal(err)
	}
	// A next CA made two hours ago that no pass has shipped yet.
	cert := pendNext(t, h, s, "")
	rec := h.r.Recorder.(*events.FakeRecorder)
	h.now = h.now.Add(2 * time.Hour)
	_, _ = h.r.Reconcile(h.ctx, request)
	if got := testutil.ToFloat64(caRotationPending); got < time.Hour.Seconds() {
		t.Fatalf("rotation pending %v s after two hours", got)
	}
	if drainEvents(rec, "StateSyncCARotationStalled") == 0 {
		t.Fatal("no Warning for a stalled rotation")
	}
	// Its shipping is then never recorded (here: the record is lost), and
	// the signing CA reaches its last week.
	s = secret()
	s.Data[caShippedKey] = []byte("never")
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.now = old.NotAfter.Add(-caForceBefore + time.Hour)
	_, _ = h.r.Reconcile(h.ctx, request)
	if got := secret().Data[caCertKey]; string(got) != string(cert) {
		t.Fatal("the next CA did not sign before the signing CA's last week")
	}
	if drainEvents(rec, "StateSyncCAPromotedEarly") == 0 {
		t.Fatal("no Warning for a promotion forced by the signing CA's expiry")
	}
	if got := testutil.ToFloat64(caRotationPending); got != 0 {
		t.Fatalf("rotation pending %v s with no next CA", got)
	}
}

// Fourth review, F3: a gateway's certificate capped by its CA's end is not
// signed again every pass in the CA's last hours, which rewrote every
// gateway's pod each pass: signing it again could not extend it.
func TestStateSyncCertCappedByItsCAIsKept(t *testing.T) {
	now := time.Now()
	caPEM, keyPEM, err := newCA(now.Add(-365*24*time.Hour + 4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := parseCA(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, csr := csrFor(t, "n")
	der, _ := base64.StdEncoding.DecodeString(csr)
	leaf, err := ca.certFor("", der, "n", now)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ca.certFor(leaf, der, "n", now.Add(time.Minute)); err != nil || again != leaf {
		t.Fatalf("a certificate capped at its CA's end was signed again (%v)", err)
	}
}

// Fifth review, F1: a next.shipped-at in the future is not believed: it is
// recorded again, with a Warning, and the promotion before the signing
// CA's expiry happens whatever it says.
func TestStateSyncCAFutureShippedAt(t *testing.T) {
	h, secret := caScene(t, "cafuture")
	rec := h.r.Recorder.(*events.FakeRecorder)
	cert := pendNext(t, h, secret(), "2099-01-01T00:00:00Z")
	h.reconcile()
	if got := string(secret().Data[caShippedKey]); got == "2099-01-01T00:00:00Z" {
		t.Fatal("a next.shipped-at in the future was not recorded again")
	}
	if drainEvents(rec, "StateSyncCAShippedAtInvalid") == 0 {
		t.Fatal("no Warning for a next.shipped-at in the future")
	}
	h.now = h.now.Add(caPromoteAfter + time.Minute)
	h.reconcile()
	if string(secret().Data[caCertKey]) != string(cert) {
		t.Fatal("the next CA did not sign after a future next.shipped-at was recorded again")
	}

}

// Fifth review, F1: in the signing CA's last week, a next.shipped-at in
// the future does not hold the forced promotion off.
func TestStateSyncCAFutureShippedAtInTheLastWeek(t *testing.T) {
	h, secret := caScene(t, "cafuture2")
	old, err := parseCert(secret().Data[caCertKey])
	if err != nil {
		t.Fatal(err)
	}
	cert := pendNext(t, h, secret(), "2099-01-01T00:00:00Z")
	h.now = old.NotAfter.Add(-caForceBefore + time.Hour)
	_, _ = h.r.Reconcile(h.ctx, request)
	if string(secret().Data[caCertKey]) != string(cert) {
		t.Fatal("a future next.shipped-at held off the promotion in the signing CA's last week")
	}
}

// Fifth review, F2: in the signing CA's last week, a next CA made a moment
// ago is not promoted on the next pass: it is shipped first, for at least
// caPromoteAfter.
func TestStateSyncCAForcedPromotionWaitsForTheBundle(t *testing.T) {
	h, secret := caScene(t, "calate")
	old, err := parseCert(secret().Data[caCertKey])
	if err != nil {
		t.Fatal(err)
	}
	h.now = old.NotAfter.Add(-3 * 24 * time.Hour)
	h.reconcile() // makes the next CA and ships it
	s := secret()
	next := string(s.Data[caNextCertKey])
	if next == "" {
		t.Fatal("rotation did not start")
	}
	// As if a gateway's write had failed: shipping not recorded.
	delete(s.Data, caShippedKey)
	if err := k8s.Update(h.ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(30 * time.Second)
	_, _ = h.r.Reconcile(h.ctx, request)
	if string(secret().Data[caCertKey]) == next {
		t.Fatal("a next CA 30 seconds old signed in the last week, before every gateway could have it")
	}
	h.now = h.now.Add(caPromoteAfter)
	_, _ = h.r.Reconcile(h.ctx, request)
	if string(secret().Data[caCertKey]) != next {
		t.Fatal("the next CA did not sign in the last week once old enough")
	}
}

// Fifth review, D1: the rotation gauge is 0 on a pass that does not read
// the CA (no pool syncs any more).
func TestStateSyncCARotationGaugeResets(t *testing.T) {
	h := newHarness(t, "cagauge")
	h.r.CASecret = "cagauge-ca"
	caRotationPending.Set(42)
	h.reconcile()
	if got := testutil.ToFloat64(caRotationPending); got != 0 {
		t.Fatalf("rotation pending %v s on a pass that read no CA", got)
	}
}
