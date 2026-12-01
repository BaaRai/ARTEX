{{/* Chart name, truncated to fit Kubernetes name limits. */}}
{{- define "artex.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Release-scoped base name for every object. */}}
{{- define "artex.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "artex.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "artex.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels for one component: include "artex.selector" (list . "panel") */}}
{{- define "artex.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ include "artex.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "artex.secretName" -}}
{{- default (printf "%s-secrets" (include "artex.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "artex.dataClaim" -}}
{{- default (printf "%s-data" (include "artex.fullname" .)) .Values.persistence.data.existingClaim -}}
{{- end -}}

{{- define "artex.keysClaim" -}}
{{- default (printf "%s-keys" (include "artex.fullname" .)) .Values.persistence.keys.existingClaim -}}
{{- end -}}

{{- define "artex.runnerURL" -}}
{{- printf "http://%s-runner:%d" (include "artex.fullname" .) (int .Values.runner.port) -}}
{{- end -}}

{{/* Image reference: include "artex.image" (list . .Values.images.runner) */}}
{{- define "artex.image" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- printf "%s:%s" $img.repository (default $root.Chart.AppVersion $img.tag) -}}
{{- end -}}

{{- define "artex.pgHost" -}}
{{- if .Values.postgres.enabled -}}
{{- printf "%s-postgres" (include "artex.fullname" .) -}}
{{- else -}}
{{- required "postgres.external.host is required when postgres.enabled=false" .Values.postgres.external.host -}}
{{- end -}}
{{- end -}}

{{/* True when the data volume is ReadWriteOnce and all mounting pods must share a node. */}}
{{- define "artex.pinToNode" -}}
{{- if eq .Values.persistence.data.accessMode "ReadWriteOnce" -}}true{{- end -}}
{{- end -}}

{{/* Extra pod annotations, every value quoted: annotation values must be strings,
     and --set safe-to-evict=false would otherwise render a YAML boolean. */}}
{{- define "artex.podAnnotations" -}}
{{- range $k, $v := . }}
{{ $k }}: {{ $v | toString | quote }}
{{- end }}
{{- end -}}

{{- define "artex.pullSecrets" -}}
{{- with .Values.images.pullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end -}}
