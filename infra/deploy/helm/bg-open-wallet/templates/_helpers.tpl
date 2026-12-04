{{/*
Chart name helper.
*/}}
{{- define "bg-open-wallet.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Release-qualified fullname helper.
*/}}
{{- define "bg-open-wallet.fullnamePrefix" -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride -}}
{{- else if contains $name .Release.Name -}}
{{- .Release.Name -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name -}}
{{- end -}}
{{- end -}}

{{- define "bg-open-wallet.fullname" -}}
{{- include "bg-open-wallet.fullnamePrefix" . | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Keep the purpose suffix and hash the full name when shortening a DNS label. */}}
{{- define "bg-open-wallet.suffixedName" -}}
{{- $full := printf "%s-%s" .prefix .suffix -}}
{{- $limit := int (.limit | default 63) -}}
{{- $result := $full -}}
{{- if gt (len $full) $limit -}}
{{- $room := int (sub (sub $limit 10) (len .suffix)) -}}
{{- if lt $room 1 -}}
{{- fail (printf "Cannot shorten %q within %d characters" $full $limit) -}}
{{- end -}}
{{- $result = printf "%s-%s-%s" (trunc $room .prefix | trimAll "-") (sha256sum $full | trunc 8) .suffix -}}
{{- end -}}
{{- if or (gt (len $result) $limit) (not (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $result)) -}}
{{- fail (printf "Rendered Kubernetes resource name %q is not a valid RFC 1035 DNS label within %d characters" $result $limit) -}}
{{- end -}}
{{- $result -}}
{{- end -}}

{{- define "bg-open-wallet.resourceName" -}}
{{- include "bg-open-wallet.suffixedName" (dict "prefix" (include "bg-open-wallet.fullnamePrefix" .root) "suffix" .suffix) -}}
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
helm.sh/chart: {{ include "bg-open-wallet.chart" .root | quote }}
app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .serviceName | quote }}
app.kubernetes.io/part-of: "bg-open-wallet"
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service | quote }}
bgow.eudi.bg/environment: {{ .root.Values.global.environment | quote }}
{{- end -}}

{{/*
Selector labels for a specific BGOW microservice.
Usage: include "bg-open-wallet.selectorLabels" (dict "root" $ "serviceName" $name)
*/}}
{{- define "bg-open-wallet.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .serviceName | quote }}
{{- end -}}

{{/*
Release-qualified Kubernetes Service name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.serviceName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" .serviceName) -}}
{{- end -}}

{{- define "bg-open-wallet.serviceAuthority" -}}
{{- $target := index .root.Values.services .serviceName -}}
{{- printf "%s:%v" (include "bg-open-wallet.serviceName" .) $target.port -}}
{{- end -}}

{{- define "bg-open-wallet.headlessServiceName" -}}
{{- printf "%s-headless" (include "bg-open-wallet.statefulSetName" .) -}}
{{- end -}}

{{/*
ServiceAccount name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.serviceAccountName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" .serviceName) -}}
{{- end -}}

{{/*
Per-service SunPKCS11 ConfigMap name.
*/}}
{{- define "bg-open-wallet.hsmConfigMapName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-pkcs11-config" .serviceName)) -}}
{{- end -}}

{{/*
Per-service HSM mTLS client Secret name.
*/}}
{{- define "bg-open-wallet.hsmMtlsSecretName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-hsm-mtls" .serviceName)) -}}
{{- end -}}

{{/*
Per-service HSM PIN Secret name.
*/}}
{{- define "bg-open-wallet.hsmPinSecretName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-hsm-pin" .serviceName)) -}}
{{- end -}}

{{/*
Per-service PostgreSQL credentials Secret name.
*/}}
{{- define "bg-open-wallet.dbCredSecretName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-pg-cred" .serviceName)) -}}
{{- end -}}

{{/*
Digest-pinned image reference with fail-closed guards against tags, malformed digests,
and synthetic placeholder digests in production: any digest whose hex is periodic with a
period of 1, 2, 4, 8, 16 or 32 characters (all-same-digit, "abab...", "deadbeef" x8, ...),
that starts with a well-known filler ("01234567", "12345678", "deadbeef", "abcdef", ...),
or that contains a run of 12 identical hex characters. Mirrored by
scripts/deploy/verify_deploy.py (is_placeholder_digest).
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
{{- if eq (include "bg-open-wallet.environment" .environment) "production" -}}
{{- $hex := trimPrefix "sha256:" $digest -}}
{{- $placeholder := false -}}
{{- range $period := list 1 2 4 8 16 32 -}}
{{- if eq $hex (repeat (div 64 $period | int) (substr 0 $period $hex)) -}}
{{- $placeholder = true -}}
{{- end -}}
{{- end -}}
{{- range $filler := list "01234567" "12345678" "0123456789" "deadbeef" "abcdef" "fedcba98" "cafebabe" "feedface" "baadf00d" -}}
{{- if hasPrefix $filler $hex -}}
{{- $placeholder = true -}}
{{- end -}}
{{- end -}}
{{- range $c := splitList "" "0123456789abcdef" -}}
{{- if contains (repeat 12 $c) $hex -}}
{{- $placeholder = true -}}
{{- end -}}
{{- end -}}
{{- if $placeholder -}}
{{- fail (printf "Service %s uses a synthetic placeholder digest ('%s'); pass release-verified digests in production" .serviceName $digest) -}}
{{- end -}}
{{- end -}}
{{- printf "%s/%s@%s" (.registry | trimSuffix "/") $repo $digest -}}
{{- end -}}

{{/*
Deployment name for a specific BGOW microservice.
*/}}
{{- define "bg-open-wallet.workloadName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" .serviceName) -}}
{{- end -}}

{{/* Leave room for pod ordinals and the 11-character ControllerRevision suffix. */}}
{{- define "bg-open-wallet.statefulSetName" -}}
{{- include "bg-open-wallet.suffixedName" (dict "prefix" (include "bg-open-wallet.fullnamePrefix" .root) "suffix" .serviceName "limit" 52) -}}
{{- end -}}

{{- define "bg-open-wallet.listenerEnvName" -}}
{{- if hasPrefix "operator-portal-" . -}}
OPERATOR_PORT
{{- else -}}
{{- $map := dict
  "wallet-provider" "BGOW_WP_PORT"
  "pid-provider" "SERVER_PORT"
  "attestation-provider" "BGOW_ATTEST_PORT"
  "trust-publication" "SERVER_PORT"
  "status-service" "SERVER_PORT"
  "rp-registry" "SERVER_PORT"
  "validation-service" "BGOW_VAL_PORT"
  "verifier" "BGOW_VERIFIER_PORT"
  "transparency-service" "BGOW_TRANSPARENCY_LISTEN"
  "witness-service" "BGOW_WITNESS_LISTEN"
  "catalogue" "BGOW_CATALOGUE_PORT"
  "provider-registry" "BGOW_PREG_PORT"
  "operator-portal" "OPERATOR_PORT"
  "incident-orchestration" "BGOW_INCIDENT_PORT"
-}}
{{- get $map . | default "" -}}
{{- end -}}
{{- end -}}

{{/*
Populate .out with effective renderable services: expands enabled operator-portal into the
5 isolated per-module workloads (operator-portal-<moduleKey>) so each *.operator.bg-open-wallet.test
authority gets its own Deployment, Service, ServiceAccount, NetworkPolicy, Ingress/HTTPRoute,
exact OPERATOR_MODULE, OPERATOR_ORIGIN, and backend connector.
*/}}
{{- define "bg-open-wallet.collectServices" -}}
{{- $root := .root -}}
{{- $out := .out -}}
{{- range $name, $svc := $root.Values.services -}}
{{- if and (eq $name "operator-portal") $svc.enabled $svc.modules -}}
{{- range $modKey := (keys $svc.modules | sortAlpha) -}}
{{- $mod := index $svc.modules $modKey -}}
{{- $modSvcName := printf "operator-portal-%s" $modKey -}}
{{- $modSvc := deepCopy $svc -}}
{{- $baseEnv := deepCopy ($modSvc.env | default dict) -}}
{{- $_ := set $baseEnv "OPERATOR_MODULE" $mod.module -}}
{{- $_ := set $baseEnv "OPERATOR_ORIGIN" (printf "https://%s" $mod.host) -}}
{{- $_ := set $baseEnv "OPERATOR_BACKEND_WRITES" (toString $mod.backendWrites) -}}
{{- $_ := set $modSvc "env" $baseEnv -}}
{{- $_ := set $modSvc "egressTargets" ($mod.egressTargets | default list) -}}
{{- $_ := set $modSvc "extraEgress" (concat ($modSvc.extraEgress | default list) ($mod.extraEgress | default list)) -}}
{{- $ing := deepCopy ($modSvc.ingress | default dict) -}}
{{- $_ := set $ing "host" $mod.host -}}
{{- $_ := set $ing "hosts" (list $mod.host) -}}
{{- if $ing.tlsSecretName -}}
{{- $_ := set $ing "tlsSecretName" (printf "operator-portal-%s-tls" $modKey) -}}
{{- end -}}
{{- if and $ing.sessionAffinity $ing.sessionAffinity.enabled -}}
{{- $_ := set $ing.sessionAffinity "cookieName" (printf "__Host-bgow-operator-%s-affinity" $modKey) -}}
{{- end -}}
{{- $_ := set $modSvc "ingress" $ing -}}
{{- $_ := set $out $modSvcName $modSvc -}}
{{- end -}}
{{- else -}}
{{- $_ := set $out $name $svc -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "bg-open-wallet.validateListenerEnv" -}}
{{- $portStr := printf "%d" (int .port) -}}
{{- if hasSuffix "_LISTEN" .envName -}}
{{- if not (regexMatch (printf "^(0\\.0\\.0\\.0|\\[::\\])?:%s$" $portStr) .value) -}}
{{- fail (printf "Service %s listener env %s (%q) must bind wildcard 0.0.0.0:%s, :%s, or [::]:%s" .serviceName .envName .value $portStr $portStr $portStr) -}}
{{- end -}}
{{- else if ne .value $portStr -}}
{{- fail (printf "Service %s listener env %s (%q) does not match configured port %s" .serviceName .envName .value $portStr) -}}
{{- end -}}
{{- end -}}

{{- define "bg-open-wallet.persistentPathEnvNames" -}}
{{- $map := dict
  "witness-service" (list "BGOW_WITNESS_ARCHIVE_ROOT")
  "transparency-service" (list "BGOW_TRANSPARENCY_ROOT")
  "rp-registry" (list "BGOW_RPREG_ACCESS_ARTIFACTS_PATH" "BGOW_RPREG_REGISTRY_STATE_PATH" "BGOW_RPREG_AUDIT_STATE_PATH")
-}}
{{- toJson (dict "names" (get $map . | default list)) -}}
{{- end -}}

{{- define "bg-open-wallet.rpRegistryCompanionPaths" -}}
{{- $files := dict -}}
{{- $companions := list -}}
{{- $stateFiles := list -}}
{{- range $path, $env := .configured -}}
{{- range $existing, $owner := $files -}}
{{- if eq (include "bg-open-wallet.pathsOverlap" (dict "a" $path "b" $existing)) "true" -}}
{{- fail (printf "Service rp-registry persistent path %q for %s overlaps %q for %s" $path $env $existing $owner) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $files $path $env -}}
{{- if eq $env "BGOW_RPREG_REGISTRY_STATE_PATH" -}}
{{- $journal := printf "%s.commit-intent" $path -}}
{{- $companions = append $companions (dict "path" $journal "owner" $env) -}}
{{- $stateFiles = append $stateFiles (dict "path" $journal "owner" $env) -}}
{{- end -}}
{{- if ne $env "BGOW_RPREG_ACCESS_ARTIFACTS_PATH" -}}
{{- $stateFiles = append $stateFiles (dict "path" $path "owner" $env) -}}
{{- end -}}
{{- end -}}
{{- range $file := $stateFiles -}}
{{- $companions = append $companions (dict "path" (printf "%s.lock" $file.path) "owner" $file.owner) -}}
{{- $companions = append $companions (dict "path" (printf "%s/.%s.staging" (dir $file.path) (base $file.path) | clean) "owner" $file.owner) -}}
{{- end -}}
{{- $paths := list -}}
{{- range $file := $companions -}}
{{- include "bg-open-wallet.validatePersistentPath" (dict "serviceName" "rp-registry" "envName" $file.owner "value" $file.path "mountPath" $.mountPath) -}}
{{- range $path, $owner := $files -}}
{{- if eq (include "bg-open-wallet.pathsOverlap" (dict "a" $path "b" $file.path)) "true" -}}
{{- fail (printf "Service rp-registry companion path %q for %s collides with %q for %s" $file.path $file.owner $path $owner) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $files $file.path $file.owner -}}
{{- $paths = append $paths $file.path -}}
{{- end -}}
{{- toJson (dict "paths" $paths) -}}
{{- end -}}

{{- define "bg-open-wallet.pathsOverlap" -}}
{{- $a := clean .a -}}
{{- $b := clean .b -}}
{{- ternary "true" "false" (or (eq $a $b) (eq $a "/") (eq $b "/") (hasPrefix (printf "%s/" $b) $a) (hasPrefix (printf "%s/" $a) $b)) -}}
{{- end -}}

{{- define "bg-open-wallet.validateNonPvcMount" -}}
{{- if not (and (kindIs "string" .mountPath) (hasPrefix "/" .mountPath)) -}}
{{- fail (printf "Service %s non-PVC volume mount %s (%v) must use an absolute mountPath" .serviceName .volumeName .mountPath) -}}
{{- end -}}
{{- range $target := .protectedPaths -}}
{{- if eq (include "bg-open-wallet.pathsOverlap" (dict "a" $.mountPath "b" $target)) "true" -}}
{{- fail (printf "Service %s non-PVC volume mount %s (%q) shadows persistent path %q" $.serviceName $.volumeName $.mountPath $target) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "bg-open-wallet.validatePersistentPath" -}}
{{- if not (and (kindIs "string" .mountPath) (hasPrefix "/" .mountPath)) -}}
{{- fail (printf "Service %s persistence.mountPath (%v) must be an absolute path" .serviceName .mountPath) -}}
{{- end -}}
{{- if contains "$" .mountPath -}}
{{- fail (printf "Service %s persistence.mountPath (%q) must be a literal path without Kubernetes variable expansion syntax" .serviceName .mountPath) -}}
{{- end -}}
{{- $normMount := clean .mountPath -}}
{{- if or (eq $normMount "/") (eq $normMount "/tmp") (hasPrefix "/tmp/" $normMount) -}}
{{- fail (printf "Service %s persistence.mountPath (%q) must not be root or under /tmp" .serviceName .mountPath) -}}
{{- end -}}
{{- if not (and (kindIs "string" .value) (hasPrefix "/" .value)) -}}
{{- fail (printf "Service %s persistent path env %s (%v) must be an absolute path inside persistence.mountPath %q" .serviceName .envName .value $normMount) -}}
{{- end -}}
{{- if contains "$" .value -}}
{{- fail (printf "Service %s persistent path env %s (%q) must be a literal path without Kubernetes variable expansion syntax" .serviceName .envName .value) -}}
{{- end -}}
{{- $normPath := clean .value -}}
{{- if or (eq $normPath "/tmp") (hasPrefix "/tmp/" $normPath) -}}
{{- fail (printf "Service %s persistent path env %s (%q) must not point to /tmp" .serviceName .envName .value) -}}
{{- end -}}
{{- if eq .serviceName "rp-registry" -}}
{{- if not (hasPrefix (printf "%s/" $normMount) $normPath) -}}
{{- fail (printf "Service %s persistent path env %s (%q -> %q) must be contained within persistence.mountPath %q (strictly inside, not equal to mount root)" .serviceName .envName .value $normPath $normMount) -}}
{{- end -}}
{{- else if not (or (eq $normPath $normMount) (hasPrefix (printf "%s/" $normMount) $normPath)) -}}
{{- fail (printf "Service %s persistent path env %s (%q -> %q) must be contained within persistence.mountPath %q" .serviceName .envName .value $normPath $normMount) -}}
{{- end -}}
{{- end -}}

{{/*
Per-service runtime environment Secret (deployment-specific and secret variables listed in
services.<name>.requiredEnv), provisioned out-of-band and injected with envFrom.
*/}}
{{- define "bg-open-wallet.envSecretName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-env" .serviceName)) -}}
{{- end -}}

{{/*
Per-service in-process TLS server Secret (tls.crt, tls.key, ca.crt).
*/}}
{{- define "bg-open-wallet.tlsSecretName" -}}
{{- include "bg-open-wallet.resourceName" (dict "root" .root "suffix" (printf "%s-tls" .serviceName)) -}}
{{- end -}}

{{/*
PostgreSQL writer endpoint hostname. Fails closed when unset (production supplies the RDS
endpoint from Terraform; no hard-coded host) or when a ":port" suffix was pasted in.
*/}}
{{- define "bg-open-wallet.postgresHost" -}}
{{- $host := .Values.global.postgres.host | default "" -}}
{{- if eq $host "" -}}
{{- fail "global.postgres.host is required: set the RDS writer endpoint hostname (terraform output postgres_endpoint)" -}}
{{- end -}}
{{- if contains ":" $host -}}
{{- fail (printf "global.postgres.host must be a hostname without port (got '%s'); the port is global.postgres.port" $host) -}}
{{- end -}}
{{- $host -}}
{{- end -}}

{{/*
HSM cluster a service is bound to: "main" (default) or "witness".
*/}}
{{- define "bg-open-wallet.hsmClusterName" -}}
{{- .svc.hsmCluster | default "main" -}}
{{- end -}}

{{/*
SunPKCS11 slotListIndex for one hsmSlots entry.
  cloudhsm    : AWS CloudHSM v2 exposes exactly one slot per cluster -> always 0.
  partitioned : one partition per logical key -> hsmSlots[].slotIndex (0..8, hsm-slots.yaml).
Usage: include "bg-open-wallet.hsmSlotListIndex" (dict "root" $ "slot" $slot "serviceName" $name)
*/}}
{{- define "bg-open-wallet.hsmSlotListIndex" -}}
{{- if eq .root.Values.global.hsm.provider "cloudhsm" -}}
0
{{- else -}}
{{- if not (hasKey .slot "slotIndex") -}}
{{- fail (printf "Service %s HSM slot %s must declare slotIndex for the partitioned HSM provider" .serviceName .slot.name) -}}
{{- end -}}
{{- .slot.slotIndex -}}
{{- end -}}
{{- end -}}

{{/*
Global fail-closed guards: PodSecurity Admission, production readiness, StatefulSet invariants.
*/}}
{{- define "bg-open-wallet.environment" -}}
{{- if not (and (kindIs "string" .) (has . (list "production" "staging" "development" "synthetic" "test"))) -}}
{{- fail "global.environment must be one of production, staging, development, synthetic, test" -}}
{{- end -}}
{{- . -}}
{{- end -}}

{{- define "bg-open-wallet.disabledServiceHosts" -}}
{{- $root := . -}}
{{- $hosts := dict -}}
{{- $headless := dict -}}
{{- $ns := regexQuoteMeta (lower $root.Release.Namespace) -}}
{{- $clusterSuffix := "([.]svc(([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+)?)?" -}}
{{- range $name, $target := $root.Values.services -}}
{{- if not $target.enabled -}}
{{- $context := dict "root" $root "serviceName" $name -}}
{{- $service := include "bg-open-wallet.serviceName" $context -}}
{{- $names := list $service (printf "%s-%s" $root.Release.Name $name) -}}
{{- if and (kindIs "bool" $target.statefulSet) $target.statefulSet -}}
{{- $statefulSet := include "bg-open-wallet.statefulSetName" $context -}}
{{- $headlessDNS := include "bg-open-wallet.headlessServiceName" $context -}}
{{- $legacy := printf "%s-%s" $root.Release.Name $name -}}
{{- range $sts, $dns := dict $statefulSet $headlessDNS $legacy (printf "%s-headless" ($legacy | trunc 54 | trimSuffix "-")) -}}
{{- $pattern := printf "^(%s-[0-9]+[.])?%s([.]%s%s)?$" (regexQuoteMeta (lower $sts)) (regexQuoteMeta (lower $dns)) $ns $clusterSuffix -}}
{{- $_ := set $headless $pattern $name -}}
{{- end -}}
{{- end -}}
{{- range $dns := $names -}}
{{- $pattern := printf "^%s([.]%s%s)?$" (regexQuoteMeta (lower $dns)) $ns $clusterSuffix -}}
{{- $_ := set $headless $pattern $name -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson (dict "services" $hosts "headless" $headless) -}}
{{- end -}}

{{- define "bg-open-wallet.validateUpstream" -}}
{{- $url := regexFind "^https?://[^/?#]*" (lower (trim .value)) -}}
{{- $authority := regexReplaceAll "^https?://" $url "" -}}
{{- if contains "@" $authority -}}
{{- fail (printf "Service %s has an HTTP upstream with forbidden userinfo" .serviceName) -}}
{{- end -}}
{{- $host := regexReplaceAll ":[0-9]*$" $authority "" | trimSuffix "." -}}
{{- with $target := get .disabledHosts.services $host -}}
{{- fail (printf "Service %s has an HTTP upstream %s pointing to disabled Service %s" $.serviceName $host $target) -}}
{{- end -}}
{{- range $pattern, $target := .disabledHosts.headless -}}
{{- if regexMatch $pattern $host -}}
{{- fail (printf "Service %s has an HTTP upstream %s pointing to disabled Service %s" $.serviceName $host $target) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Parse a canonical IPv4 CIDR into its network address and block size. */}}
{{- define "bg-open-wallet.ipv4Network" -}}
{{- $cidr := toString . -}}
{{- if not (regexMatch "^((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})/([0-9]|[12][0-9]|3[0-2])$" $cidr) -}}
{{- fail (printf "Invalid IPv4 CIDR %q" $cidr) -}}
{{- end -}}
{{- $parts := splitList "/" $cidr -}}
{{- $address := 0 -}}
{{- range $octet := splitList "." (first $parts) -}}
{{- if gt (int $octet) 255 -}}
{{- fail (printf "Invalid IPv4 CIDR %q" $cidr) -}}
{{- end -}}
{{- $address = add (mul $address 256) (int $octet) -}}
{{- end -}}
{{- $size := 1 -}}
{{- range until (int (sub 32 (int (last $parts)))) -}}
{{- $size = mul $size 2 -}}
{{- end -}}
{{- if ne (int64 (mod $address $size)) (int64 0) -}}
{{- fail (printf "Invalid IPv4 CIDR %q: host bits are set" $cidr) -}}
{{- end -}}
{{- printf "%d,%d" $address $size -}}
{{- end -}}

{{/* Return "true" iff every address remaining in an ipBlock after subtracting its except CIDRs is internal IPv4. */}}
{{- define "bg-open-wallet.ipBlockIsInternal" -}}
{{- $net := include "bg-open-wallet.ipv4Network" (.cidr | default "") | splitList "," -}}
{{- $start := int64 (first $net) -}}
{{- $size := int64 (last $net) -}}
{{- $intervals := list (dict "start" $start "end" (add $start $size)) -}}
{{- $subtract := list "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "127.0.0.0/8" "169.254.0.0/16" -}}
{{- range $exc := (.except | default list) -}}
{{- $subtract = append $subtract $exc -}}
{{- end -}}
{{- range $subCidr := $subtract -}}
{{- $subNet := include "bg-open-wallet.ipv4Network" $subCidr | splitList "," -}}
{{- $subStart := int64 (first $subNet) -}}
{{- $subEnd := add $subStart (int64 (last $subNet)) -}}
{{- $next := list -}}
{{- range $iv := $intervals -}}
{{- $s := int64 $iv.start -}}
{{- $e := int64 $iv.end -}}
{{- if or (le $subEnd $s) (ge $subStart $e) -}}
{{- $next = append $next $iv -}}
{{- else -}}
{{- if lt $s $subStart -}}
{{- $next = append $next (dict "start" $s "end" $subStart) -}}
{{- end -}}
{{- if gt $e $subEnd -}}
{{- $next = append $next (dict "start" $subEnd "end" $e) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $intervals = $next -}}
{{- end -}}
{{- ternary "true" "false" (eq (len $intervals) 0) -}}
{{- end -}}

{{/* Return "true" iff a NetworkPolicy egress rule permits TCP 443 (including omitted/empty ports, named "https", or a range covering 443). */}}
{{- define "bg-open-wallet.rulePermitsTcp443" -}}
{{- $ports := .ports -}}
{{- if not $ports -}}
true
{{- else -}}
{{- $permits := false -}}
{{- range $item := $ports -}}
{{- $proto := $item.protocol | default "TCP" -}}
{{- if eq (upper (toString $proto)) "TCP" -}}
{{- if or (not (hasKey $item "port")) (kindIs "invalid" $item.port) (eq (toString $item.port) "") -}}
{{- $permits = true -}}
{{- else if eq (lower (toString $item.port)) "https" -}}
{{- $permits = true -}}
{{- else if regexMatch "^[0-9]+$" (printf "%v" $item.port) -}}
{{- $pStart := int $item.port -}}
{{- $pEnd := $pStart -}}
{{- if and (hasKey $item "endPort") (not (kindIs "invalid" $item.endPort)) -}}
{{- if regexMatch "^[0-9]+$" (printf "%v" $item.endPort) -}}
{{- $pEnd = int $item.endPort -}}
{{- else -}}
{{- $pEnd = -1 -}}
{{- end -}}
{{- end -}}
{{- if and (ge $pEnd $pStart) (le $pStart 443) (ge $pEnd 443) -}}
{{- $permits = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- ternary "true" "false" $permits -}}
{{- end -}}
{{- end -}}

{{- define "bg-open-wallet.validateGlobal" -}}
{{- if and (hasKey .Values "nameOverride") .Values.nameOverride -}}
{{- if not (and (kindIs "string" .Values.nameOverride) (le (len .Values.nameOverride) 63) (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" .Values.nameOverride)) -}}
{{- fail (printf "nameOverride (%v) must be an RFC 1035 DNS label (^[a-z]([-a-z0-9]*[a-z0-9])?$, <= 63 chars)" .Values.nameOverride) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values "fullnameOverride") .Values.fullnameOverride -}}
{{- if not (and (kindIs "string" .Values.fullnameOverride) (le (len .Values.fullnameOverride) 63) (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" .Values.fullnameOverride)) -}}
{{- fail (printf "fullnameOverride (%v) must be an RFC 1035 DNS label (^[a-z]([-a-z0-9]*[a-z0-9])?$, <= 63 chars)" .Values.fullnameOverride) -}}
{{- end -}}
{{- end -}}
{{- $fullnamePrefix := include "bg-open-wallet.fullnamePrefix" . -}}
{{- if not (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $fullnamePrefix) -}}
{{- fail (printf "Resolved release name prefix %q must start with a lowercase letter and match ^[a-z]([-a-z0-9]*[a-z0-9])?$" $fullnamePrefix) -}}
{{- end -}}
{{- $prod := eq (include "bg-open-wallet.environment" .Values.global.environment) "production" -}}
{{- $psa := .Values.global.podSecurity | default dict -}}
{{- $netpol := .Values.global.networkPolicy | default dict -}}
{{- if $prod -}}
{{- range $mode := list "enforce" "audit" "warn" -}}
{{- if ne (index $psa $mode | default "") "restricted" -}}
{{- fail (printf "global.podSecurity.%s must be 'restricted' in production (got '%s')" $mode (index $psa $mode | default "")) -}}
{{- end -}}
{{- end -}}
{{- if not (and .Values.global.namespace .Values.global.namespace.create) -}}
{{- fail "global.namespace.create must be true in production so the chart applies the PodSecurity Admission namespace labels" -}}
{{- end -}}
{{- if not (and (kindIs "bool" $netpol.enabled) $netpol.enabled) -}}
{{- fail "global.networkPolicy.enabled must be true in production" -}}
{{- end -}}
{{- if not (and (kindIs "bool" $netpol.defaultDenyAll) $netpol.defaultDenyAll) -}}
{{- fail "global.networkPolicy.defaultDenyAll must be true in production" -}}
{{- end -}}
{{- end -}}
{{- $ingressEnabled := and .Values.global.ingress .Values.global.ingress.enabled -}}
{{- if $ingressEnabled -}}
{{- if ne (toString (.Values.global.ingress.tlsMinVersion | default "")) "1.3" -}}
{{- fail "global.ingress.tlsMinVersion must be '1.3'" -}}
{{- end -}}
{{- $allowedSuites := list "TLS_AES_256_GCM_SHA384" "TLS_AES_128_GCM_SHA256" -}}
{{- $cipherStr := .Values.global.ingress.tlsCipherSuites | default "" -}}
{{- if eq $cipherStr "" -}}
{{- fail "global.ingress.tlsCipherSuites must specify AES-GCM TLS 1.3 cipher suites" -}}
{{- end -}}
{{- range $suite := splitList ":" $cipherStr -}}
{{- if not (has $suite $allowedSuites) -}}
{{- fail (printf "global.ingress.tlsCipherSuites entry %q is prohibited; only AES-GCM TLS 1.3 suites (%s) are permitted" $suite (join ":" $allowedSuites)) -}}
{{- end -}}
{{- end -}}
{{- $edgeCustody := .Values.global.ingress.edgeTlsCustody | default "k8s-secret" -}}
{{- if not (has $edgeCustody (list "hsm-edge" "k8s-secret")) -}}
{{- fail (printf "global.ingress.edgeTlsCustody must be 'hsm-edge' or 'k8s-secret' (got %q)" $edgeCustody) -}}
{{- end -}}
{{- if and $prod (ne $edgeCustody "hsm-edge") -}}
{{- fail "global.ingress.edgeTlsCustody must be 'hsm-edge' in production (plain exportable Kubernetes TLS Secret private keys are prohibited on production public listeners)" -}}
{{- end -}}
{{- if eq $edgeCustody "hsm-edge" -}}
{{- $hsmEdge := .Values.global.ingress.hsmEdge | default dict -}}
{{- $hsmCert := $hsmEdge.certificatePath | default "" -}}
{{- $hsmKeyUri := $hsmEdge.pkcs11KeyUri | default "" -}}
{{- $hsmNginxVer := toString ($hsmEdge.nginxVersion | default "") -}}
{{- if or (not ($hsmEdge.sslRejectHandshake | default false)) (not (hasPrefix "/" $hsmCert)) (not (hasPrefix "pkcs11:" $hsmKeyUri)) (not (contains "type=private" $hsmKeyUri)) -}}
{{- fail "global.ingress.hsmEdge must enable sslRejectHandshake and bind certificatePath + pkcs11: private key URI under edgeTlsCustody=hsm-edge" -}}
{{- end -}}
{{- if not (regexMatch "^1\\.(29|[3-9][0-9])\\.[0-9]+$" $hsmNginxVer) -}}
{{- fail (printf "global.ingress.hsmEdge.nginxVersion must pin NGINX >= 1.29.0 with OpenSSL 3 pkcs11-provider for store:pkcs11: ssl_certificate_key (got %q; stock ingress-nginx v1.15.1 ships NGINX 1.27.1 which rejects store:pkcs11:)" $hsmNginxVer) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $proxyCidrs := (.Values.global.ingress | default dict).trustedProxyCidrs | default list -}}
{{- range $cidr := $proxyCidrs -}}
{{- if not (regexMatch "^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(3[0-2]|[12][0-9]|[0-9])$" (toString $cidr)) -}}
{{- fail (printf "global.ingress.trustedProxyCidrs entry '%v' is not an IPv4 CIDR" $cidr) -}}
{{- end -}}
{{- if and $prod (hasSuffix "/0" (toString $cidr)) -}}
{{- fail "global.ingress.trustedProxyCidrs must not trust every address (/0) in production" -}}
{{- end -}}
{{- end -}}
{{- range $cidr := ((.Values.global.postgres | default dict).cidrs | default list) -}}
{{- $_ := include "bg-open-wallet.ipv4Network" $cidr -}}
{{- end -}}
{{- range $cidr := ((.Values.global.hsm | default dict).clusterCidrs | default list) -}}
{{- $_ := include "bg-open-wallet.ipv4Network" $cidr -}}
{{- end -}}
{{- range $cidr := (((.Values.global.hsm | default dict).witness | default dict).clusterCidrs | default list) -}}
{{- $_ := include "bg-open-wallet.ipv4Network" $cidr -}}
{{- end -}}
{{- range $cidr := ($netpol.externalHttpsCidrs | default list) -}}
{{- $_ := include "bg-open-wallet.ipv4Network" $cidr -}}
{{- end -}}
{{- range $cidr := ($netpol.externalHttpsExceptCidrs | default list) -}}
{{- $_ := include "bg-open-wallet.ipv4Network" $cidr -}}
{{- end -}}
{{- $ingressAllowedPorts := list -}}
{{- range $allowedPort := ($netpol.ingressAllowedPorts | default list) -}}
{{- $allowedStr := printf "%v" $allowedPort -}}
{{- if not (and (or (kindIs "int" $allowedPort) (kindIs "int64" $allowedPort) (kindIs "float64" $allowedPort)) (regexMatch "^[1-9][0-9]{0,4}$" $allowedStr) (ge (int $allowedPort) 1) (le (int $allowedPort) 65535)) -}}
{{- fail (printf "global.networkPolicy.ingressAllowedPorts entry '%v' must be an integer in 1..65535" $allowedPort) -}}
{{- end -}}
{{- $ingressAllowedPorts = append $ingressAllowedPorts $allowedStr -}}
{{- end -}}
{{- $metricsAllowedPorts := list -}}
{{- range $allowedPort := ($netpol.metricsAllowedPorts | default list) -}}
{{- $allowedStr := printf "%v" $allowedPort -}}
{{- if not (and (or (kindIs "int" $allowedPort) (kindIs "int64" $allowedPort) (kindIs "float64" $allowedPort)) (regexMatch "^[1-9][0-9]{0,4}$" $allowedStr) (ge (int $allowedPort) 1) (le (int $allowedPort) 65535)) -}}
{{- fail (printf "global.networkPolicy.metricsAllowedPorts entry '%v' must be an integer in 1..65535" $allowedPort) -}}
{{- end -}}
{{- $metricsAllowedPorts = append $metricsAllowedPorts $allowedStr -}}
{{- end -}}
{{- range $name, $svc := .Values.services -}}
{{- if and (hasKey $svc "statefulSet") (not (kindIs "bool" $svc.statefulSet)) -}}
{{- fail (printf "Service %s statefulSet must be a boolean (got %v)" $name $svc.statefulSet) -}}
{{- end -}}
{{- $proxyEnv := $svc.trustedProxyCidrsEnv | default "" -}}
{{- $proxyExempt := trim (toString ($svc.trustedProxyCidrsExemptReason | default "")) -}}
{{- if and $svc.ingress $svc.ingress.exposed -}}
{{- if and $proxyExempt (or $proxyEnv (not (has $name (list "trust-publication" "status-service" "rp-registry" "catalogue")))) -}}
{{- fail (printf "Service %s has an invalid trustedProxyCidrsExemptReason" $name) -}}
{{- end -}}
{{- if and (not $proxyExempt) (not (regexMatch "^[A-Za-z_][A-Za-z0-9_]*$" $proxyEnv)) -}}
{{- fail (printf "Service %s declares ingress.exposed but has no valid trustedProxyCidrsEnv" $name) -}}
{{- end -}}
{{- end -}}
{{- if $svc.enabled -}}
{{- if eq $name "trust-publication" -}}
{{- if or (ne ($svc.env.BGOW_TRUST_READ_ONLY | toJson) "\"true\"") $svc.hsmAccess $svc.hsmSlots $svc.databaseAccess $svc.egressExternalHttps $svc.egressTargets $svc.extraEgress (not $netpol.enabled) -}}
{{- fail "trust-publication requires BGOW_TRUST_READ_ONLY=true, no HSM access, and DNS-only NetworkPolicy egress" -}}
{{- end -}}
{{- if ($svc.secretMounts | default list) -}}
{{- fail "trust-publication must mount the 30-day sealed trust archive via a read-only encrypted PersistentVolumeClaim (archivePvc), never a Kubernetes Secret (1 MiB etcd ceiling)" -}}
{{- end -}}
{{- $archivePvc := $svc.archivePvc | default dict -}}
{{- if not (and $archivePvc.enabled (eq ($archivePvc.accessMode | default "") "ReadWriteMany") ($archivePvc.readOnly | default false) $archivePvc.claimName $archivePvc.size $archivePvc.mountPath) -}}
{{- fail "trust-publication requires archivePvc with enabled=true, accessMode=ReadWriteMany (AWS EFS CSI), readOnly=true, claimName, size, and mountPath" -}}
{{- end -}}
{{- $archiveSc := tpl ($archivePvc.storageClassName | default $.Values.global.trustArchiveStorageClass | default "") $ -}}
{{- $rwoSc := ($.Values.global.persistence | default dict).storageClassName | default "" -}}
{{- if or (eq $archiveSc "") (and $rwoSc (eq $archiveSc $rwoSc)) (contains "gp3" (lower $archiveSc)) (contains "ebs" (lower $archiveSc)) -}}
{{- fail (printf "trust-publication multi-replica archivePvc cannot use EBS/gp3 StorageClass %q; configure dedicated EFS global.trustArchiveStorageClass" $archiveSc) -}}
{{- end -}}
{{- $archiveFiles := $archivePvc.files | default list -}}
{{- $requiredArchiveFiles := list "bootstrap.jws" "bootstrap-signer.spki" "projection-chain.json" "time-chain.json" "time-chain.json.prepared-final" -}}
{{- range $reqFile := $requiredArchiveFiles -}}
{{- if not (has $reqFile $archiveFiles) -}}
{{- fail (printf "trust-publication archivePvc.files must mount all 5 sealed archive files (missing %q)" $reqFile) -}}
{{- end -}}
{{- end -}}
{{- range $af := $archiveFiles -}}
{{- $afStr := toString $af -}}
{{- if or (eq $afStr "") (contains "/" $afStr) (contains ".." $afStr) (contains "$" $afStr) -}}
{{- fail (printf "trust-publication archivePvc.files entry %q must be a single regular filename" $afStr) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $name "operator-portal" -}}
{{- if and $prod $svc.enabled -}}
{{- fail "operator-portal is SYNTHETIC_FULL_V1-only and must remain disabled in production (docs/components/app-operator.md)" -}}
{{- end -}}
{{- $canonicalOpHosts := list "approval.operator.bg-open-wallet.test" "audit.operator.bg-open-wallet.test" "incident-review.operator.bg-open-wallet.test" "provider-registrar.operator.bg-open-wallet.test" "rp-registrar.operator.bg-open-wallet.test" -}}
{{- $opHost := ($svc.ingress | default dict).host | default "" -}}
{{- if not (has $opHost $canonicalOpHosts) -}}
{{- fail (printf "operator-portal ingress.host (%q) must be one of the 5 canonical SYNTHETIC_FULL_V1 module .test authorities (%s)" $opHost (join ", " $canonicalOpHosts)) -}}
{{- end -}}
{{- $opHosts := ($svc.ingress | default dict).hosts | default (list $opHost) -}}
{{- range $h := $opHosts -}}
{{- if not (has $h $canonicalOpHosts) -}}
{{- fail (printf "operator-portal ingress.hosts entry %q is not a canonical SYNTHETIC_FULL_V1 module authority" $h) -}}
{{- end -}}
{{- end -}}
{{- range $reqHost := $canonicalOpHosts -}}
{{- if not (has $reqHost $opHosts) -}}
{{- fail (printf "operator-portal ingress.hosts must wire all 5 canonical SYNTHETIC_FULL_V1 module authorities (missing %q)" $reqHost) -}}
{{- end -}}
{{- end -}}
{{- $expectedOpModules := dict
  "approval" (dict "module" "approval" "host" "approval.operator.bg-open-wallet.test")
  "audit" (dict "module" "audit" "host" "audit.operator.bg-open-wallet.test")
  "incident-review" (dict "module" "incident" "host" "incident-review.operator.bg-open-wallet.test")
  "provider-registrar" (dict "module" "provider-registrar" "host" "provider-registrar.operator.bg-open-wallet.test")
  "rp-registrar" (dict "module" "rp-registrar" "host" "rp-registrar.operator.bg-open-wallet.test")
-}}
{{- $opModules := $svc.modules | default dict -}}
{{- if ne (len $opModules) 5 -}}
{{- fail (printf "operator-portal.modules must declare all 5 canonical SYNTHETIC_FULL_V1 isolated modules (got %d)" (len $opModules)) -}}
{{- end -}}
{{- range $modKey, $spec := $expectedOpModules -}}
{{- $mod := index $opModules $modKey | default dict -}}
{{- if or (ne ($mod.module | default "") $spec.module) (ne ($mod.host | default "") $spec.host) -}}
{{- fail (printf "operator-portal.modules.%s must declare module=%q and host=%q (got module=%q host=%q)" $modKey $spec.module $spec.host ($mod.module | default "") ($mod.host | default "")) -}}
{{- end -}}
{{- $modHasBackend8444 := false -}}
{{- range $rule := (concat ($svc.extraEgress | default list) ($mod.extraEgress | default list)) -}}
{{- $ruleHasPeer := false -}}
{{- range $peer := ($rule.to | default list) -}}
{{- if or (and (kindIs "map" $peer.podSelector) (or (gt (len ($peer.podSelector.matchLabels | default dict)) 0) (gt (len ($peer.podSelector.matchExpressions | default list)) 0))) (and (kindIs "map" $peer.ipBlock) (ne ($peer.ipBlock.cidr | default "") "") (ne ($peer.ipBlock.cidr | default "") "0.0.0.0/0")) -}}
{{- $ruleHasPeer = true -}}
{{- end -}}
{{- end -}}
{{- $ruleHas8444 := false -}}
{{- range $p := ($rule.ports | default list) -}}
{{- if and (eq (upper (toString ($p.protocol | default "TCP"))) "TCP") (eq (printf "%v" ($p.port | default "")) "8444") -}}
{{- $ruleHas8444 = true -}}
{{- end -}}
{{- end -}}
{{- if and $ruleHasPeer $ruleHas8444 -}}
{{- $modHasBackend8444 = true -}}
{{- end -}}
{{- end -}}
{{- if not $modHasBackend8444 -}}
{{- fail (printf "operator-portal.modules.%s must declare an explicit extraEgress rule permitting TCP 8444 to its OPERATOR_BACKEND_ORIGIN backend" $modKey) -}}
{{- end -}}
{{- end -}}
{{- $opArgs := $svc.args | default list -}}
{{- if not (and (has "--serve-static=true" $opArgs) (has "--tls=true" $opArgs)) -}}
{{- fail "operator-portal requires args --serve-static=true and --tls=true" -}}
{{- end -}}
{{- if not (and $svc.tls $svc.tls.enabled) -}}
{{- fail "operator-portal requires tls.enabled: true for HTTPS/mTLS backend hops" -}}
{{- end -}}
{{- $opEnv := $svc.env | default dict -}}
{{- if or (ne ($opEnv.OPERATOR_TLS_CERT_FILE | default "") "/etc/bgow/tls/tls.crt") (ne ($opEnv.OPERATOR_TLS_KEY_FILE | default "") "/etc/bgow/tls/tls.key") (ne ($opEnv.OPERATOR_TLS_CLIENT_CA_FILE | default "") "/etc/bgow/tls/ca.crt") (ne ($opEnv.OPERATOR_TLS_CLIENT_AUTH | default "") "require") -}}
{{- fail "operator-portal requires OPERATOR_TLS_CERT_FILE, OPERATOR_TLS_KEY_FILE, OPERATOR_TLS_CLIENT_CA_FILE under /etc/bgow/tls and OPERATOR_TLS_CLIENT_AUTH=require" -}}
{{- end -}}
{{- if ne (($svc.probes | default dict).type | default "httpGet") "tcpSocket" -}}
{{- fail "operator-portal with mTLS client authentication (OPERATOR_TLS_CLIENT_AUTH=require) must use probes.type: tcpSocket" -}}
{{- end -}}
{{- $opExposed := and $svc.ingress $svc.ingress.exposed -}}
{{- if $opExposed -}}
{{- if ne ($svc.ingress.backendProtocol | default "HTTP") "HTTPS" -}}
{{- fail "operator-portal requires ingress.backendProtocol: HTTPS (plaintext HTTP backend hop is prohibited)" -}}
{{- end -}}
{{- $affinity := ($svc.ingress.sessionAffinity | default dict).enabled | default false -}}
{{- $multiReplica := or (gt (int ($svc.replicaCount | default 1)) 1) (and $svc.hpa $svc.hpa.enabled) -}}
{{- if and $multiReplica (not $affinity) -}}
{{- fail "operator-portal with multiple replicas requires cookie-based ingress.sessionAffinity.enabled: true" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $name "wallet-provider" -}}
{{- if ne (int ($svc.internalPort | default 0)) 8444 -}}
{{- fail "wallet-provider requires internalPort: 8444 for the dedicated internal HTTPS/mTLS issuer nonce listener" -}}
{{- end -}}
{{- if not (and $svc.tls $svc.tls.enabled) -}}
{{- fail "wallet-provider requires tls.enabled: true for the internal HTTPS/mTLS listener on port 8444" -}}
{{- end -}}
{{- $wpEnv := $svc.env | default dict -}}
{{- $wpInternalPort := tpl (toString ($wpEnv.BGOW_WP_INTERNAL_PORT | default "")) $ -}}
{{- if or (ne $wpInternalPort "8444") (ne ($wpEnv.BGOW_WP_INTERNAL_TLS_ENABLED | default "") "true") (ne ($wpEnv.BGOW_WP_INTERNAL_TLS_CERT_FILE | default "") "/etc/bgow/tls/tls.crt") (ne ($wpEnv.BGOW_WP_INTERNAL_TLS_KEY_FILE | default "") "/etc/bgow/tls/tls.key") (ne ($wpEnv.BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE | default "") "/etc/bgow/tls/ca.crt") -}}
{{- fail "wallet-provider requires BGOW_WP_INTERNAL_PORT=8444, BGOW_WP_INTERNAL_TLS_ENABLED=true, and /etc/bgow/tls cert/key/client-CA env vars" -}}
{{- end -}}
{{- $internalCallers := $svc.allowedInternalIngressServices | default list -}}
{{- range $reqCaller := list "pid-provider" "attestation-provider" -}}
{{- if not (has $reqCaller $internalCallers) -}}
{{- fail (printf "wallet-provider.allowedInternalIngressServices must include %s for TCP 8444 mTLS callbacks" $reqCaller) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (eq $name "wallet-provider") $svc.ingress $svc.ingress.exposed -}}
{{- $wpPaths := $svc.ingress.paths | default (list ($svc.ingress.path | default "/")) -}}
{{- if not $wpPaths -}}
{{- fail "wallet-provider exposed ingress must declare explicit public client paths" -}}
{{- end -}}
{{- $allowedWpPaths := list "/v1/bootstrap" "/v1/unit/" "/v1/device-evidence/" "/v1/w2w/verifier-provisioning" "/proof-of-age/v1/" "/v1/lifecycle/" -}}
{{- range $wpPath := $wpPaths -}}
{{- if not (has $wpPath $allowedWpPaths) -}}
{{- fail (printf "wallet-provider public ingress path %q is prohibited; expose only public client routes (%s) and exclude / and /internal/" $wpPath (join ", " $allowedWpPaths)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if has $name (list "pid-provider" "attestation-provider") -}}
{{- $issuerEnv := $svc.env | default dict -}}
{{- $wpInternal := tpl (toString ($issuerEnv.BGOW_WP_INTERNAL_BASE_URL | default "")) $ -}}
{{- if or (not (hasPrefix "https://" $wpInternal)) (not (hasSuffix ":8444" $wpInternal)) -}}
{{- fail (printf "%s BGOW_WP_INTERNAL_BASE_URL (%q) must use https:// on wallet-provider internal mTLS port :8444 (plaintext http:// is prohibited)" $name $wpInternal) -}}
{{- end -}}
{{- if or (ne ($issuerEnv.BGOW_INTERNAL_TLS_CA_FILE | default "") "/etc/bgow/internal-tls-client/ca.crt") (ne ($issuerEnv.BGOW_INTERNAL_TLS_CERT_FILE | default "") "/etc/bgow/internal-tls-client/tls.crt") (ne ($issuerEnv.BGOW_INTERNAL_TLS_KEY_FILE | default "") "/etc/bgow/internal-tls-client/tls.key") -}}
{{- fail (printf "%s requires BGOW_INTERNAL_TLS_CA_FILE, BGOW_INTERNAL_TLS_CERT_FILE, BGOW_INTERNAL_TLS_KEY_FILE under /etc/bgow/internal-tls-client" $name) -}}
{{- end -}}
{{- if not (has "BGOW_WP_ISSUER_CALLBACK_SECRET" ($svc.requiredEnv | default list)) -}}
{{- fail (printf "%s requiredEnv must include BGOW_WP_ISSUER_CALLBACK_SECRET" $name) -}}
{{- end -}}
{{- $hasWp8444 := false -}}
{{- range $et := ($svc.egressTargets | default list) -}}
{{- if and (eq $et.service "wallet-provider") (eq (int ($et.port | default 0)) 8444) -}}
{{- $hasWp8444 = true -}}
{{- end -}}
{{- end -}}
{{- if not $hasWp8444 -}}
{{- fail (printf "%s egressTargets must permit wallet-provider on TCP 8444" $name) -}}
{{- end -}}
{{- end -}}
{{- if eq $name "witness-service" -}}
{{- range $wb := list "ops-keys-witness-release-operator" "ops-keys-witness-independent-review" "ops-keys-witness-audit" -}}
{{- $hasWb := false -}}
{{- range $et := ($svc.egressTargets | default list) -}}
{{- if and (eq $et.service $wb) (eq (int ($et.port | default 8443)) 8443) -}}
{{- $hasWb = true -}}
{{- end -}}
{{- end -}}
{{- if not $hasWb -}}
{{- fail (printf "witness-service egressTargets must include %s on TCP 8443" $wb) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $name "rp-registry" -}}
{{- $rpReq := $svc.requiredEnv | default list -}}
{{- if or (has "BGOW_RPREG_MAKER_SUBJECT" $rpReq) (has "BGOW_RPREG_CHECKER_SUBJECT" $rpReq) -}}
{{- if ne (($svc.env | default dict).BGOW_RPREG_PROFILE_ID | default "") "synthetic-full-v1" -}}
{{- fail "rp-registry with MAKER/CHECKER registrar subjects requires BGOW_RPREG_PROFILE_ID=synthetic-full-v1" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (eq $name "rp-registry") $svc.ingress $svc.ingress.exposed -}}
{{- $rpPaths := $svc.ingress.paths | default (list ($svc.ingress.path | default "/")) -}}
{{- if not $rpPaths -}}
{{- fail "rp-registry exposed ingress must declare explicit public read paths" -}}
{{- end -}}
{{- $allowedRpPaths := list "/rp-registry/" "/v1/lookups/contact" -}}
{{- range $rpPath := $rpPaths -}}
{{- if not (has $rpPath $allowedRpPaths) -}}
{{- fail (printf "rp-registry public ingress path %q is prohibited; expose only public read routes (%s) and exclude /v1/admin/" $rpPath (join ", " $allowedRpPaths)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $prod $ingressEnabled $svc.ingress $svc.ingress.exposed $svc.ingress.tlsSecretName -}}
{{- fail (printf "Service %s must not configure an exportable Kubernetes ingress.tlsSecretName in production (use HSM-backed edge termination)" $name) -}}
{{- end -}}
{{- $portStr := printf "%v" $svc.port -}}
{{- if not (and (or (kindIs "int" $svc.port) (kindIs "int64" $svc.port) (kindIs "float64" $svc.port)) (regexMatch "^[1-9][0-9]{0,4}$" $portStr) (ge (int $svc.port) 1) (le (int $svc.port) 65535)) -}}
{{- fail (printf "Service %s port must be an integer in 1..65535 (got %v)" $name $svc.port) -}}
{{- end -}}
{{- if and (hasKey $svc "metricsPort") (not (kindIs "invalid" $svc.metricsPort)) -}}
{{- $metricsPortStr := printf "%v" $svc.metricsPort -}}
{{- if not (and (or (kindIs "int" $svc.metricsPort) (kindIs "int64" $svc.metricsPort) (kindIs "float64" $svc.metricsPort)) (regexMatch "^[1-9][0-9]{0,4}$" $metricsPortStr) (ge (int $svc.metricsPort) 1) (le (int $svc.metricsPort) 65535)) -}}
{{- fail (printf "Service %s metricsPort must be an integer in 1..65535 (got %v)" $name $svc.metricsPort) -}}
{{- end -}}
{{- if and $netpol.enabled (not (has $metricsPortStr $metricsAllowedPorts)) -}}
{{- fail (printf "Service %s advertises metricsPort %s, which is not in global.networkPolicy.metricsAllowedPorts (%v); update infra/deploy/k8s/platform-network-policies.yaml and global.networkPolicy.metricsAllowedPorts together" $name $metricsPortStr $metricsAllowedPorts) -}}
{{- end -}}
{{- end -}}
{{- range $rule := ($svc.extraEgress | default list) -}}
{{- $externalHttpsDenied := and $netpol.enabled (not $netpol.externalHttpsCidrs) -}}
{{- $permits443 := eq (include "bg-open-wallet.rulePermitsTcp443" $rule) "true" -}}
{{- range $peer := ($rule.to | default list) -}}
{{- if not (or (kindIs "map" $peer.ipBlock) (kindIs "map" $peer.namespaceSelector) (kindIs "map" $peer.podSelector)) -}}
{{- fail (printf "Service %s extraEgress has an invalid NetworkPolicy peer" $name) -}}
{{- end -}}
{{- if hasKey $peer "ipBlock" -}}
{{- if or (hasKey $peer "podSelector") (hasKey $peer "namespaceSelector") -}}
{{- fail (printf "Service %s extraEgress has an invalid NetworkPolicy peer: ipBlock cannot be combined with selectors" $name) -}}
{{- end -}}
{{- $block := $peer.ipBlock | default dict -}}
{{- $net := include "bg-open-wallet.ipv4Network" ($block.cidr | default "") | splitList "," -}}
{{- $start := int64 (first $net) -}}
{{- $size := int64 (last $net) -}}
{{- $end := add $start $size -}}
{{- range $exc := ($block.except | default list) -}}
{{- $excNet := include "bg-open-wallet.ipv4Network" $exc | splitList "," -}}
{{- $excStart := int64 (first $excNet) -}}
{{- $excSize := int64 (last $excNet) -}}
{{- $excEnd := add $excStart $excSize -}}
{{- if not (and (ge $excStart $start) (le $excEnd $end) (lt $excSize $size)) -}}
{{- fail (printf "Service %s extraEgress ipBlock except %q is not a strict subset of %q" $name $exc $block.cidr) -}}
{{- end -}}
{{- end -}}
{{- if and $externalHttpsDenied $permits443 (ne (include "bg-open-wallet.ipBlockIsInternal" $block) "true") -}}
{{- fail (printf "Service %s extraEgress permits external TCP 443 to %q while global.networkPolicy.externalHttpsCidrs is empty" $name $block.cidr) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $fixedPorts := dict "selfcare-portal" 8080 "ops-keys" 8443 "ops-keys-witness-release-operator" 8443 "ops-keys-witness-independent-review" 8443 "ops-keys-witness-audit" 8443 "wallet-unit-services" 8080 -}}
{{- if and (hasKey $fixedPorts $name) (ne (int $svc.port) (index $fixedPorts $name)) -}}
{{- fail (printf "Service %s requires port %d with the current runtime" $name (index $fixedPorts $name)) -}}
{{- end -}}
{{- if and $netpol.enabled $ingressEnabled $svc.ingress $svc.ingress.exposed (not (has $portStr $ingressAllowedPorts)) -}}
{{- fail (printf "Service %s is exposed through the ingress on port %s, which is not in global.networkPolicy.ingressAllowedPorts (%v); update infra/deploy/k8s/platform-network-policies.yaml and global.networkPolicy.ingressAllowedPorts together" $name $portStr $ingressAllowedPorts) -}}
{{- end -}}
{{- if has $name (list "selfcare-portal" "wallet-provider") -}}
{{- $envNames := keys ($svc.env | default dict) -}}
{{- range $entry := ($svc.extraEnv | default list) -}}
{{- $envNames = append $envNames $entry.name -}}
{{- end -}}
{{- $managedNames := list "BGOW_SELFCARE_HOST" -}}
{{- if eq $name "selfcare-portal" -}}
{{- $managedNames = append $managedNames "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR" -}}
{{- end -}}
{{- range $managed := $managedNames -}}
{{- if has $managed $envNames -}}
{{- fail (printf "Service %s cannot override chart-managed %s in env or extraEnv" $name $managed) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $proxyEnv $ingressEnabled $svc.ingress $svc.ingress.exposed (not $proxyCidrs) -}}
{{- fail (printf "Service %s is exposed through the ingress and resolves client addresses from X-Forwarded-For (%s); global.ingress.trustedProxyCidrs must list the ingress data-plane CIDRs" $name $svc.trustedProxyCidrsEnv) -}}
{{- end -}}
{{- if and $prod (not $svc.productionReady) -}}
{{- fail (printf "Service %s is not production-ready and must stay disabled in production: %s" $name ($svc.pendingReason | default "no reason recorded")) -}}
{{- end -}}
{{- $isStatefulSet := and (kindIs "bool" $svc.statefulSet) $svc.statefulSet -}}
{{- if and $prod (has $name (list "witness-service" "transparency-service" "rp-registry")) (not $isStatefulSet) -}}
{{- fail (printf "Service %s is a stateful archive service and requires statefulSet: true in production" $name) -}}
{{- end -}}
{{- if $isStatefulSet -}}
{{- if ne (int $svc.replicaCount) 1 -}}
{{- fail (printf "Service %s is a single-writer StatefulSet and must run exactly 1 replica (got %v)" $name $svc.replicaCount) -}}
{{- end -}}
{{- if and $svc.hpa $svc.hpa.enabled -}}
{{- fail (printf "Service %s is a single-writer StatefulSet; hpa.enabled must be false" $name) -}}
{{- end -}}
{{- if not (and $svc.persistence $svc.persistence.mountPath $svc.persistence.size) -}}
{{- fail (printf "Service %s is a StatefulSet and must declare persistence.mountPath and persistence.size" $name) -}}
{{- end -}}
{{- end -}}
{{- if and $prod (has $name (list "witness-service" "transparency-service" "rp-registry")) -}}
{{- $persistentEnvs := (include "bg-open-wallet.persistentPathEnvNames" $name | fromJson).names | default list -}}
{{- $persistentSeen := dict -}}
{{- $persistentNormalized := dict -}}
{{- $mountPath := ($svc.persistence | default dict).mountPath -}}
{{- $protectedPaths := list $mountPath -}}
{{- range $envName, $envVal := ($svc.env | default dict) -}}
{{- if has $envName $persistentEnvs -}}
{{- $resolved := tpl (toString $envVal) $ -}}
{{- include "bg-open-wallet.validatePersistentPath" (dict "serviceName" $name "envName" $envName "value" $resolved "mountPath" $mountPath) -}}
{{- $normVal := clean $resolved -}}
{{- if and (eq $name "rp-registry") (hasKey $persistentNormalized $normVal) (ne (get $persistentNormalized $normVal) $envName) -}}
{{- fail (printf "Service %s persistent path envs %s and %s must be distinct (both resolve to %q)" $name (get $persistentNormalized $normVal) $envName $normVal) -}}
{{- end -}}
{{- $_ := set $persistentNormalized $normVal $envName -}}
{{- $_ := set $persistentSeen $envName true -}}
{{- $protectedPaths = append $protectedPaths $normVal -}}
{{- end -}}
{{- end -}}
{{- range $entry := ($svc.extraEnv | default list) -}}
{{- if has $entry.name $persistentEnvs -}}
{{- if hasKey $entry "value" -}}
{{- include "bg-open-wallet.validatePersistentPath" (dict "serviceName" $name "envName" $entry.name "value" $entry.value "mountPath" $mountPath) -}}
{{- $normVal := clean $entry.value -}}
{{- if and (eq $name "rp-registry") (hasKey $persistentNormalized $normVal) (ne (get $persistentNormalized $normVal) $entry.name) -}}
{{- fail (printf "Service %s persistent path envs %s and %s must be distinct (both resolve to %q)" $name (get $persistentNormalized $normVal) $entry.name $normVal) -}}
{{- end -}}
{{- $_ := set $persistentNormalized $normVal $entry.name -}}
{{- $_ := set $persistentSeen $entry.name true -}}
{{- $protectedPaths = append $protectedPaths $normVal -}}
{{- else -}}
{{- fail (printf "Service %s persistent path env %s must specify a literal value inside persistence.mountPath %v" $name $entry.name $mountPath) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $reqPathEnv := $persistentEnvs -}}
{{- if not (hasKey $persistentSeen $reqPathEnv) -}}
{{- fail (printf "Service %s must set persistent path env %s inside persistence.mountPath %v" $name $reqPathEnv $mountPath) -}}
{{- end -}}
{{- end -}}
{{- if eq $name "rp-registry" -}}
{{- $companions := include "bg-open-wallet.rpRegistryCompanionPaths" (dict "configured" $persistentNormalized "mountPath" $mountPath) | fromJson -}}
{{- $protectedPaths = concat $protectedPaths $companions.paths -}}
{{- end -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "tmp" "mountPath" "/tmp" "protectedPaths" $protectedPaths) -}}
{{- if and $.Values.global.spire $.Values.global.spire.enabled -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "spire-agent-socket" "mountPath" $.Values.global.spire.socketDir "protectedPaths" $protectedPaths) -}}
{{- end -}}
{{- if $svc.databaseAccess -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "postgres-ca" "mountPath" "/etc/bgow/postgres-ca" "protectedPaths" $protectedPaths) -}}
{{- end -}}
{{- if and $svc.tls $svc.tls.enabled -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "tls" "mountPath" "/etc/bgow/tls" "protectedPaths" $protectedPaths) -}}
{{- end -}}
{{- range $mount := ($svc.secretMounts | default list) -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" (printf "secret-%s" $mount.name) "mountPath" $mount.mountPath "protectedPaths" $protectedPaths) -}}
{{- end -}}
{{- if $svc.hsmAccess -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "hsm-pkcs11-config" "mountPath" "/etc/bgow/hsm" "protectedPaths" $protectedPaths) -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "hsm-client" "mountPath" (($.Values.global.hsm.client | default dict).installRoot | default "" | trimSuffix "/") "protectedPaths" $protectedPaths) -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "hsm-mtls-client" "mountPath" "/etc/bgow/hsm-certs" "protectedPaths" $protectedPaths) -}}
{{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $name "volumeName" "hsm-pin" "mountPath" "/run/secrets/hsm" "protectedPaths" $protectedPaths) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Fail-closed guard preventing SoftHSM, non-PKCS#11 HSM modes, uncertified PKCS#11 libraries,
unknown slot models, inconsistent partition indices, and a witness not on its own cluster.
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
{{- $provider := .Values.global.hsm.provider | default "" -}}
{{- if not (has $provider (list "cloudhsm" "partitioned")) -}}
{{- fail (printf "global.hsm.provider must be 'cloudhsm' (AWS CloudHSM v2, single slot) or 'partitioned' (Luna/Utimaco/Entrust partitions); got '%s'" $provider) -}}
{{- end -}}
{{- $lib := .Values.global.hsm.libraryPath | default "" -}}
{{- $allowedLibs := list "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so" "/opt/hsm/lib/libCryptoki2_64.so" "/opt/hsm/lib/libcs_pkcs11_R3.so" "/opt/hsm/lib/libcknfast.so" -}}
{{- if not (has $lib $allowedLibs) -}}
{{- fail (printf "PKCS#11 libraryPath '%s' is not in the certified FIPS 140-3 Level 3 / CC EAL4+ allowlist (%s)" $lib (join ", " $allowedLibs)) -}}
{{- end -}}
{{- if and (eq $provider "cloudhsm") (ne $lib "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so") -}}
{{- fail "global.hsm.provider 'cloudhsm' requires libraryPath /opt/cloudhsm/lib/libcloudhsm_pkcs11.so" -}}
{{- end -}}
{{- $installRoot := .Values.global.hsm.client.installRoot | default "" | trimSuffix "/" -}}
{{- if or (eq $installRoot "") (not (hasPrefix (printf "%s/" $installRoot) $lib)) -}}
{{- fail (printf "global.hsm.libraryPath '%s' must live under global.hsm.client.installRoot '%s'" $lib $installRoot) -}}
{{- end -}}
{{- $slotNames := dict -}}
{{- $witnessBrokers := dict
  "ops-keys-witness-release-operator" "witness-release-operator"
  "ops-keys-witness-independent-review" "witness-independent-review"
  "ops-keys-witness-audit" "witness-audit"
-}}
{{- $allowedHsmBrokers := list "ops-keys" "ops-keys-witness-release-operator" "ops-keys-witness-independent-review" "ops-keys-witness-audit" -}}
{{- range $name, $svc := .Values.services -}}
{{- if and (not (has $name $allowedHsmBrokers)) (or $svc.hsmAccess $svc.hsmSlots) -}}
{{- fail (printf "Service %s is an application workload and may not mount direct HSM client/credentials/PIN (use OPS-KEYS broker)" $name) -}}
{{- end -}}
{{- if and $svc.enabled $svc.hsmAccess -}}
{{- $cluster := $svc.hsmCluster | default "main" -}}
{{- if not (has $cluster (list "main" "witness")) -}}
{{- fail (printf "Service %s hsmCluster must be 'main' or 'witness' (got '%s')" $name $cluster) -}}
{{- end -}}
{{- if hasKey $witnessBrokers $name -}}
{{- $expectedDomain := index $witnessBrokers $name -}}
{{- if and (ne $cluster "witness") (eq $provider "cloudhsm") -}}
{{- fail (printf "%s must use the independent witness HSM cluster (hsmCluster: witness) with AWS CloudHSM v2" $name) -}}
{{- end -}}
{{- $brokerDomain := ($svc.env | default dict).BGOW_BROKER_DOMAIN | default "" -}}
{{- if ne $brokerDomain $expectedDomain -}}
{{- fail (printf "%s must pin BGOW_BROKER_DOMAIN=%q matching infra/key-management/catalogue.json (got %q)" $name $expectedDomain $brokerDomain) -}}
{{- end -}}
{{- if or (ne (len ($svc.hsmSlots | default list)) 1) (ne ((first $svc.hsmSlots).name | default "") $expectedDomain) -}}
{{- fail (printf "%s must declare exactly one hsmSlots entry named %s" $name $expectedDomain) -}}
{{- end -}}
{{- else if eq $cluster "witness" -}}
{{- fail (printf "Service %s may not use the independent witness HSM cluster" $name) -}}
{{- end -}}
{{- if eq $provider "partitioned" -}}
{{- range $slot := $svc.hsmSlots -}}
{{- if not (hasKey $slot "slotIndex") -}}
{{- fail (printf "Service %s HSM slot %s must declare slotIndex for the partitioned HSM provider" $name $slot.name) -}}
{{- end -}}
{{- $idx := toString $slot.slotIndex -}}
{{- if not (regexMatch "^([0-9]|10)$" $idx) -}}
{{- fail (printf "Service %s HSM slot %s slotIndex must be a partition 0..10 per hsm-slots.yaml (got %s)" $name $slot.name $idx) -}}
{{- end -}}
{{- if and (hasKey $slotNames $idx) (ne (get $slotNames $idx) $slot.name) -}}
{{- fail (printf "HSM partition %s is assigned to both %s and %s" $idx (get $slotNames $idx) $slot.name) -}}
{{- end -}}
{{- $_ := set $slotNames $idx $slot.name -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
