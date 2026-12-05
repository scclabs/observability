{{- define "observability.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "observability.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "observability.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "observability.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "observability.gatewayName" -}}
{{- printf "%s-gateway" (include "observability.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "observability.internalGatewayURL" -}}
{{- $port := .Values.gateway.service.port | default 80 | int -}}
{{- printf "http://%s.%s.svc:%d" (include "observability.gatewayName" .) .Release.Namespace $port -}}
{{- end -}}

{{- define "observability.kubeportURL" -}}
{{- if .Values.gateway.auth.kubeport.url -}}
{{- .Values.gateway.auth.kubeport.url -}}
{{- else if and .Values.global .Values.global.kubeport .Values.global.kubeport.apiserverURL -}}
{{- .Values.global.kubeport.apiserverURL -}}
{{- else if .Values.gateway.auth.kubeport.autoDiscoverSameRelease -}}
{{- $apiName := printf "%s-kp-apiserver" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- printf "http://%s.%s.svc:80" $apiName .Release.Namespace -}}
{{- end -}}
{{- end -}}
