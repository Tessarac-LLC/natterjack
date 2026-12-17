{{/* Chart label value. */}}
{{- define "natterjack.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Labels every object carries. */}}
{{- define "natterjack.labels" -}}
helm.sh/chart: {{ include "natterjack.chart" . }}
app.kubernetes.io/part-of: natterjack
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{/* Selector labels of a component; call with (dict "root" $ "component" "agent"). */}}
{{- define "natterjack.selectorLabels" -}}
app.kubernetes.io/name: natterjack-{{ .component }}
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
{{- end -}}

{{/* All labels of a component's objects. */}}
{{- define "natterjack.componentLabels" -}}
{{ include "natterjack.labels" .root }}
{{ include "natterjack.selectorLabels" . }}
{{- end -}}

{{/* The selector both binaries use to find agent pods. */}}
{{- define "natterjack.agentSelector" -}}
app.kubernetes.io/name=natterjack-agent,app.kubernetes.io/component=agent,app.kubernetes.io/instance={{ .Release.Name }}
{{- end -}}

{{/* The selector the controller finds its own pods with. */}}
{{- define "natterjack.controllerSelector" -}}
app.kubernetes.io/name=natterjack-controller,app.kubernetes.io/component=controller,app.kubernetes.io/instance={{ .Release.Name }}
{{- end -}}

{{/* Object name prefix, unique per release. */}}
{{- define "natterjack.fullname" -}}
{{- if contains "natterjack" .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "natterjack-%s" .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "natterjack.controller.serviceAccount" -}}
{{- default (printf "%s-controller" (include "natterjack.fullname" .)) .Values.controller.serviceAccount.name -}}
{{- end -}}

{{- define "natterjack.agent.serviceAccount" -}}
{{- default (printf "%s-agent" (include "natterjack.fullname" .)) .Values.agent.serviceAccount.name -}}
{{- end -}}

{{/* Image reference; call with (dict "root" $ "image" .Values.agent.image). */}}
{{- define "natterjack.image" -}}
{{- if .image.digest -}}
{{ .image.repository }}@{{ .image.digest }}
{{- else -}}
{{ .image.repository }}:{{ default .root.Chart.AppVersion .image.tag }}
{{- end -}}
{{- end -}}

{{- define "natterjack.pullSecrets" -}}
{{- with .Values.images.pullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
The agent's flags, shared by its init container (--prepare) and the agent,
so both see the same configuration.
*/}}
{{- define "natterjack.agent.args" -}}
- --agent-selector={{ include "natterjack.agentSelector" . }}
{{- with .Values.agent.excludedCIDRs }}
- --excluded-cidrs={{ join "," . }}
{{- end }}
- --steering={{ .Values.agent.steering }}
- --bpf-dir=/sys/fs/bpf/natterjack
- --mark-mask={{ .Values.agent.markMask }}
- --route-table-base={{ .Values.agent.routeTableBase }}
- --rule-priority={{ .Values.agent.rulePriority }}
- --tunnel-port={{ .Values.agent.tunnelPort }}
- --next-tunnel-port={{ .Values.agent.nextTunnelPort }}
- --send-next-tunnel-port={{ .Values.agent.sendNextTunnelPort }}
- --wireguard-port={{ .Values.agent.wireguardPort }}
- --next-wireguard-port={{ .Values.agent.nextWireguardPort }}
- --probe-port={{ .Values.agent.probePort }}
- --state-sync-port={{ .Values.agent.stateSyncPort }}
- --state-sync-wait={{ .Values.agent.stateSyncWait }}
- --steered-takeover-wait={{ .Values.agent.steeredTakeoverWait }}
- --steered-ghost-max={{ .Values.agent.steeredGhostMax }}
- --steered-ghost-max-age={{ .Values.agent.steeredGhostMaxAge }}
- --syn-retry-after={{ .Values.agent.synRetryAfter }}
- --gateway-link={{ .Values.agent.gatewayLink }}
- --state-dir={{ .Values.agent.stateDir }}
- --mss={{ .Values.agent.mss }}
- --tunnel-mtu={{ .Values.agent.tunnelMTU }}
- --nat64-translator-ipv6={{ .Values.agent.nat64.translatorIPv6 }}
- --nat64-translator-ipv4={{ .Values.agent.nat64.translatorIPv4 }}
- --nat64-node-prefix={{ .Values.agent.nat64.nodePrefix }}
- --conntrack-tcp-established-timeout={{ .Values.agent.conntrack.tcpEstablishedTimeout }}
- --conntrack-udp-timeout={{ .Values.agent.conntrack.udpTimeout }}
- --conntrack-udp-stream-timeout={{ .Values.agent.conntrack.udpStreamTimeout }}
- --conntrack-icmp-timeout={{ .Values.agent.conntrack.icmpTimeout }}
- --self-test-url={{ .Values.agent.selfTest.url }}
- --self-test-interval={{ .Values.agent.selfTest.interval }}
- --standby-test-addr={{ .Values.agent.selfTest.standbyAddress }}
- --resync={{ .Values.agent.resync }}
- --metrics-bind-address=:{{ .Values.agent.ports.metrics }}
- --health-probe-bind-address=:{{ .Values.agent.ports.health }}
- --zap-log-level={{ .Values.agent.logLevel }}
{{- end }}

{{/*
The node and pod the agent runs as, from the downward API.
*/}}
{{- define "natterjack.agent.env" -}}
- name: NODE_NAME
  valueFrom:
    fieldRef:
      fieldPath: spec.nodeName
- name: POD_NAME
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: POD_NAMESPACE
  valueFrom:
    fieldRef:
      fieldPath: metadata.namespace
{{- end }}
