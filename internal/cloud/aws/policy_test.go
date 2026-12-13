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

package aws

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	v1 "github.com/Tessarac-LLC/natterjack/api/v1alpha1"
)

type statement struct {
	Sid       string
	Effect    string
	Action    []string
	Resource  string
	Condition map[string]map[string]any
}

func policy(t *testing.T) []statement {
	t.Helper()
	doc, err := Policy("prod")
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Statement []statement }
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	return p.Statement
}

// Every call the provider can make is granted by the policy and, for a
// GatewayLoadBalancer pool, the load balancer policy; nothing else is.
func TestPolicyGrantsExactlyTheProviderInterfaces(t *testing.T) {
	var want []string
	for prefix, it := range map[string]reflect.Type{"ec2:": reflect.TypeFor[EC2](), "elasticloadbalancing:": reflect.TypeFor[ELBv2]()} {
		for i := range it.NumMethod() {
			want = append(want, prefix+it.Method(i).Name)
		}
	}
	var got []string
	for _, s := range slices.Concat(policy(t), loadBalancerPolicy(t), stateSyncPolicy(t)) {
		if s.Effect != "Allow" {
			t.Fatalf("%s: unexpected effect %s", s.Sid, s.Effect)
		}
		for _, a := range s.Action {
			if !slices.Contains(got, a) {
				got = append(got, a)
			}
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("policy grants %v, provider uses %v", got, want)
	}
}

const testTG = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/natterjack/0123456789abcdef"

func loadBalancerPolicy(t *testing.T) []statement {
	t.Helper()
	doc, err := LoadBalancerPolicy("prod", testTG)
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Statement []statement }
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	return p.Statement
}

// The load balancer policy writes only to its one target group and moves
// addresses only onto this cluster's egress ENIs.
func TestLoadBalancerPolicyScopesWrites(t *testing.T) {
	ps := loadBalancerPolicy(t)
	for _, s := range ps {
		write := slices.ContainsFunc(s.Action, func(a string) bool { return !strings.Contains(a, ":Describe") })
		if write && s.Resource == "*" {
			t.Fatalf("%s grants a write on *", s.Sid)
		}
	}
	if ps[1].Resource != testTG || !slices.Equal(ps[1].Action, []string{"elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:RegisterTargets"}) {
		t.Fatalf("registration must be limited to the target group: %+v", ps[1])
	}
	eni := ps[2].Condition["StringEquals"]
	if !slices.Equal(ps[2].Action, []string{"ec2:AssignPrivateIpAddresses"}) || eni["aws:ResourceTag/"+v1.TagEgress] != "true" || eni["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("address moves must be limited to this cluster's egress ENIs: %+v", ps[2])
	}
	// A target group name from Terraform's name_prefix, and an ID longer
	// than the 16 hex digits AWS's examples show: ELBv2 issued this one.
	for _, good := range []string{"arn:aws:elasticloadbalancing:us-west-2:111122223333:targetgroup/njgw-61ea27a236729b6e00eef3c557/0010dbb008d702414f"} {
		if _, err := LoadBalancerPolicy("prod", good); err != nil {
			t.Errorf("target group %q refused: %v", good, err)
		}
	}
	for _, bad := range []string{"", "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/gwy/nj/0123456789abcdef", `arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/a"b/0123456789abcdef`, "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/nj/"} {
		if _, err := LoadBalancerPolicy("prod", bad); err == nil {
			t.Errorf("target group %q accepted", bad)
		}
	}
}

func stateSyncPolicy(t *testing.T) []statement {
	t.Helper()
	doc, err := StateSyncPolicy("prod")
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Statement []statement }
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	return p.Statement
}

// The state sync policy moves egress addresses only onto this cluster's
// egress ENIs, and associates only this cluster's Elastic IPs with them.
func TestStateSyncPolicyScopesWrites(t *testing.T) {
	ps := stateSyncPolicy(t)
	for _, s := range ps {
		write := slices.ContainsFunc(s.Action, func(a string) bool { return !strings.Contains(a, ":Describe") })
		if write && (s.Resource == "*" || len(s.Condition["StringEquals"]) == 0) {
			t.Fatalf("%s grants a write without a resource tag condition", s.Sid)
		}
	}
	if !slices.Equal(ps[0].Action, []string{"ec2:DescribeAddresses"}) {
		t.Fatalf("the only read is DescribeAddresses: %+v", ps[0])
	}
	eni := ps[1].Condition["StringEquals"]
	if !slices.Equal(ps[1].Action, []string{"ec2:AssignPrivateIpAddresses", "ec2:AssociateAddress"}) || ps[1].Resource != "arn:*:ec2:*:*:network-interface/*" ||
		eni["aws:ResourceTag/"+v1.TagEgress] != "true" || eni["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("address moves must be limited to this cluster's egress ENIs: %+v", ps[1])
	}
	eip := ps[2].Condition["StringEquals"]
	if !slices.Equal(ps[2].Action, []string{"ec2:AssociateAddress"}) || ps[2].Resource != "arn:*:ec2:*:*:elastic-ip/*" || len(eip) != 1 || eip["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("associations must be limited to this cluster's Elastic IPs: %+v", ps[2])
	}
	// Security groups are set only on this cluster's egress ENIs, and only
	// to this cluster's groups.
	if len(ps) != 5 {
		t.Fatalf("%d statements; want 5", len(ps))
	}
	sg := ps[3].Condition["StringEquals"]
	if !slices.Equal(ps[3].Action, []string{"ec2:ModifyNetworkInterfaceAttribute"}) || ps[3].Resource != "arn:*:ec2:*:*:network-interface/*" ||
		sg["aws:ResourceTag/"+v1.TagEgress] != "true" || sg["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("security group changes must be limited to this cluster's egress ENIs: %+v", ps[3])
	}
	sg = ps[4].Condition["StringEquals"]
	if !slices.Equal(ps[4].Action, []string{"ec2:ModifyNetworkInterfaceAttribute"}) || ps[4].Resource != "arn:*:ec2:*:*:security-group/*" ||
		len(sg) != 1 || sg["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("a slot may be given only this cluster's security groups: %+v", ps[4])
	}
	if _, err := StateSyncPolicy(`a"b`); err == nil {
		t.Fatal("an unsafe cluster name was accepted")
	}
}

// The Terraform module grants the state sync policy this package
// documents, exactly.
func TestTerraformModuleGrantsTheStateSyncPolicy(t *testing.T) {
	module, err := os.ReadFile("../../../deploy/terraform/aws/controller-policy-statesync.json.tftpl")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(string(module), "${cluster_name}", "CLUSTER_NAME"); got != stateSyncPolicyTemplate {
		t.Fatalf("deploy/terraform/aws/controller-policy-statesync.json.tftpl differs from policy_statesync.json:\n%s", got)
	}
}

// Writes are never granted on "*" and always carry a tag condition.
func TestPolicyScopesWrites(t *testing.T) {
	for _, s := range policy(t) {
		write := slices.ContainsFunc(s.Action, func(a string) bool { return !strings.HasPrefix(a, "ec2:Describe") })
		if !write {
			continue
		}
		if s.Resource == "*" || len(s.Condition["StringEquals"]) == 0 {
			t.Fatalf("%s grants a write without a resource tag condition", s.Sid)
		}
	}
	eni := policy(t)[1].Condition["StringEquals"]
	if eni["aws:ResourceTag/"+v1.TagEgress] != "true" || eni["aws:ResourceTag/"+v1.TagCluster] != "prod" {
		t.Fatalf("ENI statement does not require the egress and cluster tags: %v", eni)
	}
	if _, ok := policy(t)[3].Condition["StringEquals"]["aws:ResourceTag/kubernetes.io/cluster/prod"]; !ok {
		t.Fatal("cluster name not substituted into the self-managed node tag key")
	}
	for i, tag := range []string{v1.TagRoutes, v1.TagRoutesNAT64} {
		routes := policy(t)[4+i]
		if !slices.Equal(routes.Action, []string{"ec2:ReplaceRoute"}) || routes.Resource != "arn:*:ec2:*:*:route-table/*" ||
			len(routes.Condition["StringEquals"]) != 1 || routes.Condition["StringEquals"]["aws:ResourceTag/"+tag] != "prod" {
			t.Fatalf("a route statement must allow only ReplaceRoute, only on route tables tagged %s=prod: %+v", tag, routes)
		}
	}
}

func TestPolicyRejectsUnsafeClusterNames(t *testing.T) {
	for _, bad := range []string{"", `a"b`, "a/b", "-a", strings.Repeat("a", 101), "CLUSTER NAME"} {
		if _, err := Policy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The Terraform module grants the controller the same policy the provider
// documents; a change to one without the other fails here.
func TestTerraformModuleGrantsThisPolicy(t *testing.T) {
	module, err := os.ReadFile("../../../deploy/terraform/aws/controller-policy.json.tftpl")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(string(module), "${cluster_name}", "CLUSTER_NAME"); got != policyTemplate {
		t.Fatalf("deploy/terraform/aws/controller-policy.json.tftpl differs from policy.json:\n%s", got)
	}
}

// The Terraform module grants the load balancer policy this package
// documents, exactly.
func TestTerraformModuleGrantsTheLoadBalancerPolicy(t *testing.T) {
	module, err := os.ReadFile("../../../deploy/terraform/aws/controller-policy-gwlb.json.tftpl")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.NewReplacer("${cluster_name}", "CLUSTER_NAME", "${target_group_arn}", "TARGET_GROUP_ARN").Replace(string(module))
	if got != loadBalancerPolicyTemplate {
		t.Fatalf("deploy/terraform/aws/controller-policy-gwlb.json.tftpl differs from policy_gwlb.json:\n%s", got)
	}
}

// cloudFormationPolicies are the JSON policy documents of the CloudFormation
// controller template's role, in order: each block under "PolicyDocument:
// !Sub |".
func cloudFormationPolicies(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../../deploy/cloudformation/controller.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	var docs []string
	for i := 0; i < len(lines); i++ {
		if !strings.HasSuffix(lines[i], "PolicyDocument: !Sub |") {
			continue
		}
		key := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
		var doc []string
		for i++; i < len(lines); i++ {
			l := lines[i]
			if strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) <= key {
				break
			}
			doc = append(doc, l)
		}
		i--
		docs = append(docs, strings.Join(doc, "\n"))
	}
	return docs
}

// The CloudFormation template grants the same policies, statement for
// statement, once its substitutions are made: the partition is any, and
// the cluster name and target group are the placeholders' values.
func TestCloudFormationGrantsThesePolicies(t *testing.T) {
	docs := cloudFormationPolicies(t)
	if len(docs) != 3 {
		t.Fatalf("found %d Sub'd policy documents in controller.yaml; want the controller's, the load balancer's and state sync's", len(docs))
	}
	sub := strings.NewReplacer("${AWS::Partition}", "*", "${ClusterName}", "CLUSTER_NAME", "${TargetGroupArn}", "TARGET_GROUP_ARN")
	for i, want := range []struct{ name, doc string }{{"policy.json", policyTemplate}, {"policy_gwlb.json", loadBalancerPolicyTemplate}, {"policy_statesync.json", stateSyncPolicyTemplate}} {
		var got, exp any
		if err := json.Unmarshal([]byte(sub.Replace(docs[i])), &got); err != nil {
			t.Fatalf("CloudFormation policy %d: %v", i, err)
		}
		if err := json.Unmarshal([]byte(want.doc), &exp); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, exp) {
			t.Errorf("deploy/cloudformation/controller.yaml's policy %d differs from %s:\n%s", i, want.name, docs[i])
		}
	}
}

// The Terraform module's slot ENIs leave their security groups to the
// controller after creation (ignore_changes): it adds a state sync slot's
// untracked group while its gateway holds it, and an apply must not take it
// off, nor show it as drift. Mocked terraform test runs cannot put a
// change the controller made into state, so the module text is checked.
func TestTerraformLeavesSlotSecurityGroupsToTheController(t *testing.T) {
	for file, resource := range map[string]string{"main.tf": `resource "aws_network_interface" "slot" {`, "gwlb.tf": `resource "aws_network_interface" "slot_gwlb" {`} {
		b, err := os.ReadFile("../../../deploy/terraform/aws/" + file)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		i := strings.Index(src, resource)
		if i < 0 {
			t.Fatalf("%s: no %s", file, resource)
		}
		block := src[i:]
		if j := strings.Index(block[1:], "\nresource "); j >= 0 {
			block = block[:j+1]
		}
		k := strings.Index(block, "ignore_changes")
		if k < 0 {
			t.Fatalf("%s: %s ignores no changes", file, resource)
		}
		list := block[k:]
		list = list[:strings.Index(list, "]")+1]
		if !strings.Contains(list, "security_groups") {
			t.Fatalf("%s: %s does not leave its security groups to the controller: %s", file, resource, list)
		}
		if !strings.Contains(block, "security_groups    = [aws_security_group.slot.id]") {
			t.Fatalf("%s: %s is created with more than the slot group", file, resource)
		}
	}
}
