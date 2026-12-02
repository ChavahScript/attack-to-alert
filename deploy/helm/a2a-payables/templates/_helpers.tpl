{{- define "a2a.name" -}}{{ .Release.Name | trunc 40 | trimSuffix "-" }}{{- end -}}

{{- define "a2a.secretName" -}}
{{ default (printf "%s-secrets" (include "a2a.name" .)) .Values.secrets.existingSecret }}
{{- end -}}

{{- define "a2a.labels" -}}
app.kubernetes.io/part-of: a2a
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "a2a.appImage" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}

{{/* Same limits as x-app in lab/compose.yaml: no root, no capability, a read-only root file system. */}}
{{- define "a2a.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "a2a.podSecurity" -}}
runAsNonRoot: true
seccompProfile:
  type: RuntimeDefault
{{- end -}}
