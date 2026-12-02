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
Release-qualified Kubernetes Service name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.serviceName" -}}
{{- printf "%s-%s" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
ServiceAccount name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.serviceAccountName" -}}
{{- printf "%s-%s" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Per-service SunPKCS11 ConfigMap name.
*/}}
{{- define "bg-open-wallet.hsmConfigMapName" -}}
{{- printf "%s-%s-pkcs11-config" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Per-service HSM mTLS client Secret name.
*/}}
{{- define "bg-open-wallet.hsmMtlsSecretName" -}}
{{- printf "%s-%s-hsm-mtls" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Per-service HSM PIN Secret name.
*/}}
{{- define "bg-open-wallet.hsmPinSecretName" -}}
{{- printf "%s-%s-hsm-pin" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Per-service PostgreSQL credentials Secret name.
*/}}
{{- define "bg-open-wallet.dbCredSecretName" -}}
{{- printf "%s-%s-pg-cred" (include "bg-open-wallet.fullname" .root) .serviceName | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Digest-pinned image reference with fail-closed guards against tags, malformed digests,
and synthetic repeated-hex placeholder digests in production.
Usage: include "bg-open-wallet.imageRef" (dict "registry" $.Values.global.imageRegistry "environment" $.Values.global.environment "image" $svc.image "serviceName" $name)
*/}}
{{- define "bg-open-wallet.imageRef" -}}
{{- $repo := .image.repository | default "" -}}
{{- $digest := .image.digest | default "" -}}
{{- if eq $repo "" -}}
{{- fail (printf "Service %s must specify image.repository" .serviceName) -}}
{{- end -}}
{{- if contains ":" $repo -}}
{{- fail (printf "Service %s image.repository ('%s') must not include a tag or colon; pin via image.digest only" .serviceName $repo) -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail (printf "Service %s must pin an immutable lowercase sha256 image digest matching ^sha256:[0-9a-f]{64}$ (got '%s')" .serviceName $digest) -}}
{{- end -}}
{{- if eq (.environment | default "") "production" -}}
{{- $hex := trimPrefix "sha256:" $digest -}}
{{- if or (eq $hex (repeat 32 (substr 0 2 $hex))) (eq $hex (repeat 16 (substr 0 4 $hex))) -}}
{{- fail (printf "Service %s uses a synthetic repeated-hex placeholder digest ('%s'); pass release-verified digests in production" .serviceName $digest) -}}
{{- end -}}
{{- end -}}
{{- printf "%s/%s@%s" (.registry | trimSuffix "/") $repo $digest -}}
{{- end -}}

{{/*
Fail-closed guard preventing SoftHSM, non-PKCS#11 HSM modes, or uncertified PKCS#11 libraries.
*/}}
{{- define "bg-open-wallet.validateHsmPolicy" -}}
{{- if .Values.global.hsm.softHsmEnabled -}}
{{- fail "SoftHSM is strictly prohibited in BGOW Kubernetes deployments; configure hardware PKCS#11 HSM" -}}
{{- end -}}
{{- if not .Values.global.hsm.forbidSoftHsm -}}
{{- fail "global.hsm.forbidSoftHsm must be true in BGOW Kubernetes deployments" -}}
{{- end -}}
{{- if ne .Values.global.hsm.mode "pkcs11" -}}
{{- fail (printf "Unsupported HSM mode '%s'; only 'pkcs11' hardware HSM is permitted" .Values.global.hsm.mode) -}}
{{- end -}}
{{- $lib := .Values.global.hsm.libraryPath | default "" -}}
{{- $allowedLibs := list "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so" "/opt/hsm/lib/libCryptoki2_64.so" "/opt/hsm/lib/libcs_pkcs11_R3.so" "/opt/hsm/lib/libcknfast.so" -}}
{{- if not (has $lib $allowedLibs) -}}
{{- fail (printf "PKCS#11 libraryPath '%s' is not in the certified FIPS 140-3 Level 3 / CC EAL4+ allowlist (%s)" $lib (join ", " $allowedLibs)) -}}
{{- end -}}
{{- end -}}
