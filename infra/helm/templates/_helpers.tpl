{{/*
Expand the name of the chart.
*/}}
{{- define "morrow.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "morrow.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "morrow.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "morrow.labels" -}}
helm.sh/chart: {{ include "morrow.chart" . }}
{{ include "morrow.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
The worker and the scheduler carry the same name and instance labels as the API, so every selector
also names the component. Without it the Service would send requests to pods that serve nothing.
*/}}
{{- define "morrow.selectorLabels" -}}
app.kubernetes.io/name: {{ include "morrow.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "morrow.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "morrow.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "morrow.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default (printf "%s-api" .Chart.AppVersion)) }}
{{- end }}

{{/* Name of the Secret the pods read: the chart's own, or the one named in secrets.existingSecret. */}}
{{- define "morrow.secretName" -}}
{{- .Values.secrets.existingSecret | default (include "morrow.fullname" .) }}
{{- end }}

{{- define "morrow.migrateSecretName" -}}
{{- include "morrow.fullname" . | trunc 55 | trimSuffix "-" }}-migrate
{{- end }}

{{/* "true" when the production rules apply (backend/app.py and entrypoint.sh read the same variable). */}}
{{- define "morrow.production" -}}
{{- if has (toString .Values.env.MORROW_ENVIRONMENT) (list "production" "prod") }}true{{ end }}
{{- end }}

{{/* "true" when a Celery broker is configured. Without one, scans run inside the API process. */}}
{{- define "morrow.hasBroker" -}}
{{- if or .Values.secrets.redisUrl .Values.secrets.existingSecret }}true{{ end }}
{{- end }}

{{- define "morrow.usesPostgres" -}}
{{- if ne (toString (.Values.env.MORROW_MAIN_DB_BACKEND | default "postgres")) "sqlite" }}true{{ end }}
{{- end }}

{{/* The host name in publicUrl, without scheme, port or path. */}}
{{- define "morrow.publicHost" -}}
{{- if .Values.publicUrl }}
{{- $host := (urlParse .Values.publicUrl).host }}
{{- regexReplaceAll ":[0-9]+$" $host "" }}
{{- end }}
{{- end }}

{{/* Most API pods this release may run at once. */}}
{{- define "morrow.maxReplicas" -}}
{{- if .Values.autoscaling.enabled }}{{ int .Values.autoscaling.maxReplicas }}{{ else }}{{ int .Values.replicaCount }}{{ end }}
{{- end }}

{{/*
Everything that must be right before this release can run, reported together. A missing value stops
the render: the chart never falls back to a default password, key or sign-in mode.
*/}}
{{- define "morrow.validate" -}}
{{- $errors := list }}
{{- $s := .Values.secrets }}
{{- if or .Values.postgresql .Values.redis }}
{{- $errors = append $errors "postgresql.* and redis.* were removed: the chart never installed either one. Point secrets.databaseUrl and secrets.redisUrl at servers you run." }}
{{- end }}
{{- if and .Values.publicUrl (not (regexMatch "^https?://[^/]+$" .Values.publicUrl)) }}
{{- $errors = append $errors "publicUrl must be a scheme and a host with no path or trailing slash, such as https://morrow.example.com" }}
{{- end }}
{{- if include "morrow.production" . }}
{{- if not .Values.publicUrl }}
{{- $errors = append $errors "publicUrl is required: the address people open, such as https://morrow.example.com" }}
{{- end }}
{{- if not $s.existingSecret }}
{{- range $key, $why := dict
  "databaseUrl" "postgresql://USER:PASSWORD@HOST:5432/DB of a PostgreSQL server you run"
  "redisUrl" "redis://:PASSWORD@HOST:6379/0 of a Redis server you run"
  "pqVaultMasterKey" "a Fernet key that seals stored credentials"
  "pqPlatformAdminKey" "a random string of at least 32 characters"
  "airlockSigningKey" "64 random hex characters"
  "jwtIssuer" "the issuer of your identity provider"
  "jwtAudience" "the audience your identity provider puts in its tokens"
  "jwksUrl" "the https:// JWKS address of your identity provider" }}
{{- if not (index $s $key) }}
{{- $errors = append $errors (printf "secrets.%s is required: %s" $key $why) }}
{{- end }}
{{- end }}
{{- end }}
{{- else if and (include "morrow.usesPostgres" .) (not $s.databaseUrl) (not $s.existingSecret) }}
{{- $errors = append $errors "secrets.databaseUrl is required unless env.MORROW_MAIN_DB_BACKEND is sqlite" }}
{{- end }}
{{- if gt (int (include "morrow.maxReplicas" .)) 1 }}
{{- if ne (toString .Values.env.MORROW_AUXILIARY_STATE_MIGRATED) "1" }}
{{- $errors = append $errors "more than one API replica needs env.MORROW_AUXILIARY_STATE_MIGRATED=\"1\": some features keep state in a local SQLite file until you have moved them (docs/FEATURE_STORE_POSTGRES_MIGRATION.md)" }}
{{- end }}
{{- if and .Values.persistence.enabled (ne .Values.persistence.accessMode "ReadWriteMany") }}
{{- $errors = append $errors "more than one API replica cannot share one ReadWriteOnce volume: set persistence.enabled=false or persistence.accessMode=ReadWriteMany" }}
{{- end }}
{{- end }}
{{- if and .Values.ingress.enabled (not .Values.ingress.hosts) (not .Values.publicUrl) }}
{{- $errors = append $errors "ingress.enabled needs publicUrl or ingress.hosts" }}
{{- end }}
{{- if $errors }}
{{- fail (printf "\n\nThis release cannot run yet:\n  - %s\n\nSecrets can also come from a Secret you manage: set secrets.existingSecret. See the comments in values.yaml.\n" (join "\n  - " $errors)) }}
{{- end }}
{{- end }}

{{/* Pod settings shared by the API, the worker and the scheduler. */}}
{{- define "morrow.podSpec" -}}
serviceAccountName: {{ include "morrow.serviceAccountName" . }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
# Without this, a release named "morrow" would inject MORROW_PORT, MORROW_SERVICE_HOST and so on.
enableServiceLinks: false
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/* Container settings shared by every Morrow container. */}}
{{- define "morrow.container" -}}
image: {{ include "morrow.image" . | quote }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  {{- toYaml .Values.securityContext | nindent 2 }}
envFrom:
  - configMapRef:
      name: {{ include "morrow.fullname" . }}
  - secretRef:
      name: {{ include "morrow.secretName" . }}
volumeMounts:
  - name: data
    mountPath: /data
  - name: tmp
    mountPath: /tmp
{{- end }}

{{- define "morrow.podAnnotations" -}}
checksum/config: {{ include (print .Template.BasePath "/configmap.yaml") . | sha256sum }}
checksum/secret: {{ include (print .Template.BasePath "/secret.yaml") . | sha256sum }}
{{- with .Values.podAnnotations }}
{{ toYaml . }}
{{- end }}
{{- end }}
