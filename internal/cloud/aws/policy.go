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
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

// policyTemplate is the controller's complete IAM policy. CLUSTER_NAME is
// replaced with the cluster's name.
//
//go:embed policy.json
var policyTemplate string

// clusterName matches EKS cluster names, which is also the safe subset for
// the kubernetes.io/cluster/<name> tag.
var clusterName = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{0,99}$`)

// Policy returns the least-privilege IAM policy for a controller managing
// the given cluster. The controller can read EC2 networking state, and can
// attach or detach only ENIs tagged for egress in this cluster, and only on
// instances that belong to this cluster.
func Policy(cluster string) (string, error) {
	if !clusterName.MatchString(cluster) {
		return "", fmt.Errorf("cluster name %q is not a valid EKS cluster name", cluster)
	}
	return strings.ReplaceAll(policyTemplate, "CLUSTER_NAME", cluster), nil
}

// loadBalancerPolicyTemplate is what a GatewayLoadBalancer pool adds to the
// controller's policy. CLUSTER_NAME and TARGET_GROUP_ARN are replaced.
//
//go:embed policy_gwlb.json
var loadBalancerPolicyTemplate string

// targetGroupARN matches an Elastic Load Balancing target group ARN.
var targetGroupARN = regexp.MustCompile(`^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup/[A-Za-z0-9-]{1,32}/[0-9a-f]+$`)

// LoadBalancerPolicy returns what the controller additionally needs for a
// pool behind the Gateway Load Balancer whose target group is arn: read the
// load balancer, register and deregister targets only in that group, and
// move target addresses only onto this cluster's egress ENIs.
func LoadBalancerPolicy(cluster, arn string) (string, error) {
	if !clusterName.MatchString(cluster) {
		return "", fmt.Errorf("cluster name %q is not a valid EKS cluster name", cluster)
	}
	if !targetGroupARN.MatchString(arn) {
		return "", fmt.Errorf("%q is not a target group ARN", arn)
	}
	return strings.NewReplacer("CLUSTER_NAME", cluster, "TARGET_GROUP_ARN", arn).Replace(loadBalancerPolicyTemplate), nil
}

// stateSyncPolicyTemplate is what egress addresses (spec.stateSync) add to
// the controller's policy. CLUSTER_NAME is replaced.
//
//go:embed policy_statesync.json
var stateSyncPolicyTemplate string

// StateSyncPolicy returns what the controller additionally needs for slots
// with egress addresses: read Elastic IPs, move egress addresses only onto
// this cluster's egress ENIs, and associate only this cluster's Elastic IPs
// (tagged natterjack.io/cluster), only with those ENIs.
func StateSyncPolicy(cluster string) (string, error) {
	if !clusterName.MatchString(cluster) {
		return "", fmt.Errorf("cluster name %q is not a valid EKS cluster name", cluster)
	}
	return strings.ReplaceAll(stateSyncPolicyTemplate, "CLUSTER_NAME", cluster), nil
}
