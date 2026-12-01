{{/*
Chart name helper.
*/}}
{{- define "bg-open-wallet.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Release-qualified fullname helper.
*/}}
{{- define "bg-open-wallet.fullname" -}}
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

{{/*
Chart label value.
*/}}
{{- define "bg-open-wallet.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels for a specific BGOW microservice.
Usage: include "bg-open-wallet.serviceLabels" (dict "root" $ "serviceName" $name)
*/}}
{{- define "bg-open-wallet.serviceLabels" -}}
helm.sh/chart: {{ include "bg-open-wallet.chart" .root }}
app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .serviceName }}
app.kubernetes.io/part-of: bg-open-wallet
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
bgow.eudi.bg/environment: {{ .root.Values.global.environment | quote }}
{{- end -}}

{{/*
Selector labels for a specific BGOW microservice.
Usage: include "bg-open-wallet.selectorLabels" (dict "root" $ "serviceName" $name)
*/}}
{{- define "bg-open-wallet.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .serviceName }}
{{- end -}}

{{/*
ServiceAccount name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.serviceAccountName" -}}
{{- printf "%s-%s" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Digest-pinned image reference with fail-closed guard against floating tags or missing sha256 digest.
Usage: include "bg-open-wallet.imageRef" (dict "registry" $.Values.global.imageRegistry "image" $svc.image "serviceName" $name)
*/}}
{{- define "bg-open-wallet.imageRef" -}}
{{- if not (hasPrefix "sha256:" (.image.digest | default "")) -}}
{{- fail (printf "Service %s must pin an immutable sha256 image digest; floating tags are forbidden" .serviceName) -}}
{{- end -}}
{{- if hasSuffix ":latest" .image.repository -}}
{{- fail (printf "Service %s image repository must not use :latest tag" .serviceName) -}}
{{- end -}}
{{- printf "%s/%s@%s" (.registry | trimSuffix "/") .image.repository .image.digest -}}
{{- end -}}

{{/*
Fail-closed guard preventing SoftHSM or non-PKCS#11 HSM configuration.
*/}}
{{- define "bg-open-wallet.validateHsmPolicy" -}}
{{- if .Values.global.hsm.softHsmEnabled -}}
{{- fail "SoftHSM is strictly prohibited in BGOW Kubernetes deployments; configure hardware PKCS#11 HSM" -}}
{{- end -}}
{{- if ne .Values.global.hsm.mode "pkcs11" -}}
{{- fail (printf "Unsupported HSM mode '%s'; only 'pkcs11' hardware HSM is permitted" .Values.global.hsm.mode) -}}
{{- end -}}
{{- if contains "softhsm" (lower (.Values.global.hsm.libraryPath | default "")) -}}
{{- fail "PKCS#11 libraryPath must not reference SoftHSM" -}}
{{- end -}}
{{- end -}}
