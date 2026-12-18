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

// Package admission tests the chart's admission policies on a real API
// server: make chart-lint renders the chart for several release names into
// NATTERJACK_RENDERED, one file per release, and this loads each and acts as
// that release's controller.
package admission

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

const ns = "natterjack"

// TestControllerEvictsOnlyItsOwnReplicas checks, for every rendered release,
// that the controller may evict pods named as its Deployment's pods are,
// however long the release name, and no other pod.
func TestControllerEvictsOnlyItsOwnReplicas(t *testing.T) {
	dir := os.Getenv("NATTERJACK_RENDERED")
	if dir == "" {
		t.Skip("run by make chart-lint, which renders the chart")
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set; run make chart-lint")
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, n := range []string{ns, "elsewhere"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no renderings in %s (%v)", dir, err)
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".yaml"), func(t *testing.T) {
			r := load(t, admin, f)
			ctl := as(t, cfg, scheme, "system:serviceaccount:"+ns+":"+r.controllerSA)
			// The API server enforces a new policy once it has loaded it:
			// wait until it refuses a pod it must, before testing.
			probe := pod(t, admin, ns, "", r.fullname+"-agent-")
			deadline := time.Now().Add(30 * time.Second)
			for err := evict(ctx, ctl, probe); err == nil || !strings.Contains(err.Error(), "only evict its own replicas"); err = evict(ctx, ctl, probe) {
				if time.Now().After(deadline) {
					t.Fatalf("the eviction policy never took effect: %v", err)
				}
				time.Sleep(200 * time.Millisecond)
			}
			// A pod of the controller's Deployment: its ReplicaSet names it
			// <deployment>-<template hash>-, which the API server cuts to 58
			// characters before adding 5 random ones.
			// Template hashes of every length, encoded as Kubernetes encodes
			// them, so the whole alphabet and every cut are exercised.
			for n := 1; n <= 10; n++ {
				for _, digits := range []string{"0123456789", "9876543210"} {
					hash := utilrand.SafeEncodeString(digits[:n])
					own := pod(t, admin, ns, "", r.deployment+"-"+hash+"-")
					if err := evict(ctx, ctl, own); err != nil {
						t.Fatalf("the controller may not evict its own replica %s (hash %q): %v", own.Name, hash, err)
					}
				}
			}
			others := []*corev1.Pod{
				pod(t, admin, ns, "", r.fullname+"-agent-"),
				// Names that share the prefix but not the shape, kept under 63
				// characters, which only a cut generated name reaches.
				pod(t, admin, ns, lookalike(r.deployment, "-agent-lookalike"), ""),
				pod(t, admin, ns, lookalike(r.deployment, "-canary-agent-x1y2z"), ""),
				pod(t, admin, ns, lookalike(r.deployment, "-abcde"), ""),
				// 63 characters with the prefix. For a short release, whose
				// names are never cut, even in the safe alphabet; for a long
				// one, out of it (in it, the name is a cut name's exact shape).
				pod(t, admin, ns, pad63(r.deployment+"-", padding(r.deployment)), ""),
				pod(t, admin, "elsewhere", "", r.deployment+"-7f688dcf7f-"),
			}
			if strings.Contains(r.deployment, ".") {
				// A dot in the release name matches only a dot.
				others = append(others, pod(t, admin, ns, "", strings.ReplaceAll(r.deployment, ".", "x")+"-7f688dcf7f-"))
			}
			for _, other := range others {
				err := evict(ctx, ctl, other)
				if err == nil || !strings.Contains(err.Error(), "only evict its own replicas") {
					t.Errorf("evicting %s/%s: %v; want refused by the policy", other.Namespace, other.Name, err)
				}
			}
		})
	}
}

// pad63 pads s to 63 characters with c, cutting it first if it is longer.
func pad63(s, c string) string {
	if len(s) > 62 {
		s = s[:62]
	}
	return s + strings.Repeat(c, 63-len(s))
}

// padding is "b", in Kubernetes' safe alphabet for generated names, for a
// release whose names are never cut (a prefix under 48 characters), and
// "a", outside it, for one whose are.
func padding(deployment string) string {
	if len(deployment)+1 < 48 {
		return "b"
	}
	return "a"
}

// lookalike is a pod name made of the deployment's name, cut so the whole
// stays under 63 characters, and suffix.
func lookalike(deployment, suffix string) string {
	if n := 62 - len(suffix); len(deployment) > n {
		deployment = strings.TrimSuffix(deployment[:n], "-")
	}
	return deployment + suffix
}

type release struct{ fullname, deployment, controllerSA, agentSA, instance string }

// load creates the rendering's admission policies and bindings, and reads
// the names the test needs from it.
func load(t *testing.T, c client.Client, file string) release {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var r release
	for _, doc := range bytes.Split(raw, []byte("\n---")) {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal(doc, &u.Object); err != nil || len(u.Object) == 0 {
			continue
		}
		component := u.GetLabels()["app.kubernetes.io/component"]
		switch {
		case u.GetKind() == "Deployment" && component == "controller":
			r.deployment = u.GetName()
			r.fullname = strings.TrimSuffix(r.deployment, "-controller")
			r.instance = u.GetLabels()["app.kubernetes.io/instance"]
		case u.GetKind() == "ServiceAccount" && component == "controller":
			r.controllerSA = u.GetName()
		case u.GetKind() == "ServiceAccount" && component == "agent":
			r.agentSA = u.GetName()
		case strings.HasPrefix(u.GetKind(), "ValidatingAdmissionPolicy"):
			if err := c.Create(context.Background(), u); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Delete(context.Background(), u) })
		}
	}
	if r.deployment == "" || r.controllerSA == "" {
		t.Fatalf("%s renders no controller Deployment or ServiceAccount", file)
	}
	return r
}

func as(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, user string) client.Client {
	t.Helper()
	return asWith(t, cfg, scheme, user, nil)
}

// asWith is as, with the extra user info a bound ServiceAccount token
// carries (the pod it is bound to).
func asWith(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, user string, extra map[string][]string) client.Client {
	t.Helper()
	c := rest.CopyConfig(cfg)
	// RBAC is checked by the chart e2e; admission is what is tested here.
	c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}, Extra: extra}
	cl, err := client.New(c, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func pod(t *testing.T, c client.Client, namespace, name, generate string) *corev1.Pod {
	t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, GenerateName: generate, Namespace: namespace},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "c"}}},
	}
	if err := c.Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), p, client.GracePeriodSeconds(0)) })
	return p
}

// evict asks for a dry-run eviction: admission decides, nothing is evicted.
func evict(ctx context.Context, c client.Client, p *corev1.Pod) error {
	ev := &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace}}
	if err := c.SubResource("eviction").Create(ctx, p, ev, client.DryRunAll); err != nil {
		return fmt.Errorf("%s: %w", p.Name, err)
	}
	return nil
}

// TestAgentChangesOnlyItsOwnPodStatus checks, for every rendered release,
// that an agent may change its own pod's status conditions, and neither
// another pod's status nor any pod's labels or annotations: those carry its
// assignment and state sync certificate, which only the controller writes,
// and a pods/status update would otherwise change them.
func TestAgentChangesOnlyItsOwnPodStatus(t *testing.T) {
	dir := os.Getenv("NATTERJACK_RENDERED")
	if dir == "" {
		t.Skip("run by make chart-lint, which renders the chart")
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set; run make chart-lint")
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no renderings in %s (%v)", dir, err)
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".yaml"), func(t *testing.T) {
			r := load(t, admin, f)
			if r.agentSA == "" {
				t.Skip("renders no agent")
			}
			own := pod(t, admin, ns, "", r.fullname+"-agent-")
			other := pod(t, admin, ns, "", r.fullname+"-agent-")
			agent := asWith(t, cfg, scheme, "system:serviceaccount:"+ns+":"+r.agentSA, map[string][]string{"authentication.kubernetes.io/pod-name": {own.Name}})
			// status sets a condition on p as the agent, after change edits
			// the copy it sends.
			status := func(p *corev1.Pod, change func(*corev1.Pod)) error {
				cur := &corev1.Pod{}
				if err := admin.Get(ctx, client.ObjectKeyFromObject(p), cur); err != nil {
					t.Fatal(err)
				}
				cur.Status.Conditions = append(cur.Status.Conditions, corev1.PodCondition{Type: "natterjack.io/test", Status: corev1.ConditionTrue, Message: utilrand.String(8)})
				cur.Status.Conditions = cur.Status.Conditions[len(cur.Status.Conditions)-1:]
				if change != nil {
					change(cur)
				}
				return agent.Status().Update(ctx, cur)
			}
			// Wait for the policy to load: another pod's status is refused.
			deadline := time.Now().Add(30 * time.Second)
			for err := status(other, nil); err == nil || !strings.Contains(err.Error(), "only change its own pod's status"); err = status(other, nil) {
				if time.Now().After(deadline) {
					t.Fatalf("the agent policy never took effect: %v", err)
				}
				time.Sleep(200 * time.Millisecond)
			}
			if err := status(own, nil); err != nil {
				t.Fatalf("an agent may not set a condition on its own pod: %v", err)
			}
			for name, change := range map[string]func(*corev1.Pod){
				"add an annotation": func(p *corev1.Pod) {
					p.Annotations = map[string]string{"natterjack.io/statesync-cert": "forged"}
				},
				"add a label":     func(p *corev1.Pod) { p.Labels = map[string]string{"natterjack.io/gateway": "true"} },
				"add a finalizer": func(p *corev1.Pod) { p.Finalizers = []string{"evil.example/block"} },
			} {
				err := status(own, change)
				if err == nil || !strings.Contains(err.Error(), "may not change its pod's labels, annotations, finalizers or owner references") {
					t.Errorf("%s through its own pod's status: %v; want refused by the policy", name, err)
				}
			}
			// Status beyond its natterjack.io/ conditions is the kubelet's:
			// an agent may not move its pod's addresses (the agent metrics
			// Service's endpoints follow them), its phase, or a condition of
			// another owner.
			for name, change := range map[string]func(*corev1.Pod){
				"set its hostIP": func(p *corev1.Pod) { p.Status.HostIP = "203.0.113.8" },
				"set its podIP": func(p *corev1.Pod) {
					p.Status.PodIP = "203.0.113.7"
					p.Status.PodIPs = []corev1.PodIP{{IP: "203.0.113.7"}}
				},
				"set its phase":             func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded },
				"set its message":           func(p *corev1.Pod) { p.Status.Message = "forged" },
				"set its nominatedNodeName": func(p *corev1.Pod) { p.Status.NominatedNodeName = "elsewhere" },
			} {
				err := status(own, change)
				if err == nil || !strings.Contains(err.Error(), "may change only its pod's status conditions") {
					t.Errorf("%s through its own pod's status: %v; want refused by the policy", name, err)
				}
			}
			err := status(own, func(p *corev1.Pod) {
				p.Status.Conditions = append(p.Status.Conditions, corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionTrue})
			})
			if err == nil || !strings.Contains(err.Error(), "may change only natterjack.io/ conditions") {
				t.Errorf("set the pod's Ready condition: %v; want refused by the policy", err)
			}
			// An annotation the controller wrote is neither changed nor
			// removed by the agent.
			cur := &corev1.Pod{}
			if err := admin.Get(ctx, client.ObjectKeyFromObject(own), cur); err != nil {
				t.Fatal(err)
			}
			cur.Annotations = map[string]string{"natterjack.io/gateway": "{}"}
			if err := admin.Update(ctx, cur); err != nil {
				t.Fatal(err)
			}
			for name, change := range map[string]func(*corev1.Pod){
				"change it": func(p *corev1.Pod) { p.Annotations["natterjack.io/gateway"] = `{"slotID":"eni-x"}` },
				"remove it": func(p *corev1.Pod) { p.Annotations = nil },
			} {
				err := status(own, change)
				if err == nil || !strings.Contains(err.Error(), "may not change its pod's labels, annotations, finalizers or owner references") {
					t.Errorf("%s: %v; want refused by the policy", name, err)
				}
			}
			if err := status(own, nil); err != nil {
				t.Fatalf("with an annotation on its pod, an agent may not set a condition: %v", err)
			}
			// Owner references: the API server's pod status strategy drops
			// them from a status update (Kubernetes 1.37), so the policy
			// sees no change; it would refuse one that got through.
			err = status(own, func(p *corev1.Pod) {
				p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "00000000-0000-0000-0000-000000000001"}}
			})
			after := &corev1.Pod{}
			if gerr := admin.Get(ctx, client.ObjectKeyFromObject(own), after); gerr != nil {
				t.Fatal(gerr)
			}
			if err == nil && len(after.OwnerReferences) > 0 {
				t.Errorf("an agent gave its own pod an owner through its status: %v", after.OwnerReferences)
			}
			// The agent's own write, a strategic merge patch of one
			// condition, is admitted, with metadata on the pod or none.
			smp := []byte(`{"status":{"conditions":[{"type":"natterjack.io/test","status":"False","reason":"x","message":"y","lastTransitionTime":"2026-12-13T00:00:00Z"}]}}`)
			if err := agent.Status().Patch(ctx, own.DeepCopy(), client.RawPatch(types.StrategicMergePatchType, smp)); err != nil {
				t.Fatalf("the agent's condition patch: %v", err)
			}
			bare := pod(t, admin, ns, "", r.fullname+"-agent-")
			bareAgent := asWith(t, cfg, scheme, "system:serviceaccount:"+ns+":"+r.agentSA, map[string][]string{"authentication.kubernetes.io/pod-name": {bare.Name}})
			if err := bareAgent.Status().Patch(ctx, bare.DeepCopy(), client.RawPatch(types.StrategicMergePatchType, smp)); err != nil {
				t.Fatalf("the agent's condition patch on a pod with no labels or annotations: %v", err)
			}
		})
	}
}

// TestControllerChangesOnlyAgentPodLabels checks, for every rendered
// release, that the controller may change an agent pod's natterjack.io/
// labels and annotations, and none of its other labels, its spec, its
// finalizers (which would hold it in Terminating) or its owner references
// (which would hand it to the garbage collector), nor any other pod.
func TestControllerChangesOnlyAgentPodLabels(t *testing.T) {
	dir := os.Getenv("NATTERJACK_RENDERED")
	if dir == "" {
		t.Skip("run by make chart-lint, which renders the chart")
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("KUBEBUILDER_ASSETS is not set; run make chart-lint")
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no renderings in %s (%v)", dir, err)
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".yaml"), func(t *testing.T) {
			r := load(t, admin, f)
			ctl := as(t, cfg, scheme, "system:serviceaccount:"+ns+":"+r.controllerSA)
			instance := strings.TrimSuffix(strings.TrimPrefix(f, filepath.Dir(f)+string(filepath.Separator)), ".yaml")
			agentPod := func() *corev1.Pod {
				p := pod(t, admin, ns, "", r.fullname+"-agent-")
				p.Labels = map[string]string{
					"app.kubernetes.io/name":      "natterjack-agent",
					"app.kubernetes.io/component": "agent",
					"app.kubernetes.io/instance":  r.instance,
				}
				if err := admin.Update(ctx, p); err != nil {
					t.Fatal(err)
				}
				return p
			}
			// update changes p as the controller, from its current state.
			update := func(p *corev1.Pod, change func(*corev1.Pod)) error {
				cur := &corev1.Pod{}
				if err := admin.Get(ctx, client.ObjectKeyFromObject(p), cur); err != nil {
					t.Fatal(err)
				}
				change(cur)
				return ctl.Update(ctx, cur)
			}
			setLabel := func(p *corev1.Pod) { p.Labels["natterjack.io/gateway"] = utilrand.String(5) }
			own := agentPod()
			// Wait for the policy to load: a label outside natterjack.io/ is
			// refused.
			deadline := time.Now().Add(30 * time.Second)
			// A new value each time: a probe admitted before the policy
			// loaded leaves its label, and the same value again would be no
			// change.
			foreign := func(p *corev1.Pod) { p.Labels["team"] = utilrand.String(5) }
			for err := update(own, foreign); err == nil || !strings.Contains(err.Error(), "only change natterjack.io/ labels and annotations"); err = update(own, foreign) {
				if time.Now().After(deadline) {
					t.Fatalf("the controller policy for agent pods never took effect (%s): %v", instance, err)
				}
				time.Sleep(200 * time.Millisecond)
			}
			if err := update(own, setLabel); err != nil {
				t.Fatalf("the controller may not set a natterjack.io/ label on an agent pod: %v", err)
			}
			if err := update(own, func(p *corev1.Pod) {
				p.Annotations = map[string]string{"natterjack.io/gateway": "{}"}
			}); err != nil {
				t.Fatalf("the controller may not set a natterjack.io/ annotation on an agent pod: %v", err)
			}
			for name, c := range map[string]struct {
				change func(*corev1.Pod)
				want   string
			}{
				"add a finalizer": {
					func(p *corev1.Pod) { p.Finalizers = append(p.Finalizers, "example.test/hold") },
					"may not change a pod's finalizers or owner references",
				},
				"add a natterjack.io/ finalizer": {
					func(p *corev1.Pod) { p.Finalizers = append(p.Finalizers, "natterjack.io/hold") },
					"may not change a pod's finalizers or owner references",
				},
				"set an owner reference": {func(p *corev1.Pod) {
					p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "00000000-0000-0000-0000-000000000001"}}
				}, "may not change a pod's finalizers or owner references"},
				"change its spec": {
					func(p *corev1.Pod) { p.Spec.ActiveDeadlineSeconds = new(int64(1)) },
					"may not change a pod's spec",
				},
				"add another label": {
					func(p *corev1.Pod) { p.Labels["owner"] = "x" },
					"only change natterjack.io/ labels and annotations",
				},
			} {
				err := update(own, c.change)
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("%s: %v; want refused with %q", name, err, c.want)
				}
			}
			// A finalizer someone else put on the pod is the controller's to
			// keep, not to remove.
			held := agentPod()
			cur := &corev1.Pod{}
			if err := admin.Get(ctx, client.ObjectKeyFromObject(held), cur); err != nil {
				t.Fatal(err)
			}
			cur.Finalizers = []string{"example.test/keep"}
			if err := admin.Update(ctx, cur); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = update(held, func(p *corev1.Pod) { p.Finalizers = nil })
				cur := &corev1.Pod{}
				if admin.Get(ctx, client.ObjectKeyFromObject(held), cur) == nil {
					cur.Finalizers = nil
					_ = admin.Update(ctx, cur)
				}
			})
			if err := update(held, func(p *corev1.Pod) { p.Finalizers = nil }); err == nil || !strings.Contains(err.Error(), "may not change a pod's finalizers or owner references") {
				t.Errorf("remove another's finalizer: %v; want refused by the policy", err)
			}
			if err := update(held, setLabel); err != nil {
				t.Errorf("label an agent pod that carries another's finalizer: %v", err)
			}
			// A pod that is not this release's agent.
			other := pod(t, admin, ns, "", r.fullname+"-agent-")
			if err := update(other, func(p *corev1.Pod) { p.Labels = map[string]string{"natterjack.io/gateway": "x"} }); err == nil || !strings.Contains(err.Error(), "only change agent pods") {
				t.Errorf("label a pod that is not an agent: %v; want refused by the policy", err)
			}
		})
	}
}

// TestAgentPolicyNamesEveryPodStatusField fails when the Kubernetes API this
// module builds against gives PodStatus a field the agent policy does not
// name: CEL cannot walk a typed object's fields, so the policy keeps every
// status field but conditions unchanged by naming each one, and a field it
// does not name is one an agent could write.
func TestAgentPolicyNamesEveryPodStatusField(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "charts", "natterjack", "templates", "admission.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	policy := string(raw)
	st := reflect.TypeFor[corev1.PodStatus]()
	for i := range st.NumField() {
		name, _, _ := strings.Cut(st.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" || name == "conditions" {
			continue
		}
		want := "object.?status.?" + name + " == oldObject.?status.?" + name
		if !strings.Contains(policy, want) {
			t.Errorf("PodStatus.%s (%s) is not kept by the agent policy: want %q in admission.yaml", st.Field(i).Name, name, want)
		}
	}
}
