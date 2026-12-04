{{/*
Shared pod template for Deployments and StatefulSets.
Usage: include "bg-open-wallet.podTemplate" (dict "root" $ "serviceName" $name "svc" $svc)
*/}}
{{- define "bg-open-wallet.podTemplate" -}}
{{- $root := .root -}}
{{- $serviceName := .serviceName -}}
{{- $svc := .svc -}}
{{- $g := $root.Values.global -}}
{{- $probeType := ($svc.probes.type | default "httpGet") -}}
{{- $probeScheme := ($svc.probes.scheme | default "HTTP") -}}
{{- $cluster := include "bg-open-wallet.hsmClusterName" (dict "svc" $svc) -}}
{{- $hsmCluster := ternary $g.hsm.witness $g.hsm (eq $cluster "witness") -}}
{{- $installRoot := $g.hsm.client.installRoot | default "" | trimSuffix "/" -}}
{{- $cloudhsm := eq $g.hsm.provider "cloudhsm" -}}
{{- $tlsEnabled := and $svc.tls $svc.tls.enabled -}}
{{- $persistence := $svc.persistence | default dict -}}
{{- if and (hasKey $svc "statefulSet") (not (kindIs "bool" $svc.statefulSet)) -}}
{{- fail (printf "Service %s statefulSet must be a boolean (got %v)" $serviceName $svc.statefulSet) -}}
{{- end -}}
{{- if and (not (has $serviceName (list "ops-keys" "ops-keys-witness-release-operator" "ops-keys-witness-independent-review" "ops-keys-witness-audit"))) (or $svc.hsmAccess $svc.hsmSlots) -}}
{{- fail (printf "Service %s is an application workload and may not mount direct HSM client/credentials/PIN (use OPS-KEYS broker)" $serviceName) -}}
{{- end -}}
{{- $hasMetrics := and (hasKey $svc "metricsPort") (not (kindIs "invalid" $svc.metricsPort)) -}}
metadata:
  labels:
    {{- include "bg-open-wallet.serviceLabels" (dict "root" $root "serviceName" $serviceName) | nindent 4 }}
  annotations:
    {{- if $hasMetrics }}
    prometheus.io/scrape: "true"
    prometheus.io/port: {{ int $svc.metricsPort | quote }}
    prometheus.io/path: "/metrics"
    {{- else }}
    prometheus.io/scrape: "false"
    {{- end }}
    bgow.eudi.bg/production-ready: {{ $svc.productionReady | default false | toString | quote }}
    {{- if $svc.requiredEnv }}
    bgow.eudi.bg/env-secret: {{ include "bg-open-wallet.envSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
    bgow.eudi.bg/required-env: {{ join "," $svc.requiredEnv | quote }}
    {{- end }}
spec:
  serviceAccountName: {{ include "bg-open-wallet.serviceAccountName" (dict "root" $root "serviceName" $serviceName) | quote }}
  automountServiceAccountToken: false
  {{- with $g.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  nodeSelector:
    {{- toYaml (merge (dict) ($svc.nodeSelector | default dict) ($g.nodeSelector | default dict)) | nindent 4 }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    fsGroupChangePolicy: OnRootMismatch
    seccompProfile:
      type: RuntimeDefault
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: topology.kubernetes.io/zone
      whenUnsatisfiable: ScheduleAnyway
      labelSelector:
        matchLabels:
          {{- include "bg-open-wallet.selectorLabels" (dict "root" $root "serviceName" $serviceName) | nindent 10 }}
  {{- if $svc.hsmAccess }}
  initContainers:
    # Stages the vendor PKCS#11 client (library + config) from a digest-pinned image into a
    # memory-backed emptyDir; no shared, mutable PVC holds HSM client code.
    - name: hsm-client-stage
      image: {{ include "bg-open-wallet.imageRef" (dict "registry" $g.imageRegistry "environment" $g.environment "image" $g.hsm.client.image "serviceName" "global.hsm.client") | quote }}
      imagePullPolicy: {{ $g.imagePullPolicy | quote }}
      command:
        - /bin/sh
        - -ec
      args:
        - |
          for entry in {{ $installRoot }}/* {{ $installRoot }}/.[!.]* {{ $installRoot }}/..?*; do
            [ -e "$entry" ] || [ -L "$entry" ] || continue
            cp -RP "$entry" /staging/
          done
          {{- if $cloudhsm }}
          mkdir -p /staging/etc
          chmod u+w /staging/etc
          cp /hsm-config/cloudhsm-pkcs11.cfg /staging/etc/cloudhsm-pkcs11.cfg
          cp /hsm-cluster-ca/ca.crt /staging/etc/customerCA.crt
          {{- end }}
          test -f /staging/{{ trimPrefix (printf "%s/" $installRoot) $g.hsm.libraryPath }}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
      resources:
        requests:
          cpu: 50m
          memory: 64Mi
        limits:
          cpu: 200m
          memory: 128Mi
      volumeMounts:
        - name: hsm-client
          mountPath: /staging
        - name: hsm-pkcs11-config
          mountPath: /hsm-config
          readOnly: true
        {{- if $cloudhsm }}
        - name: hsm-cluster-ca
          mountPath: /hsm-cluster-ca
          readOnly: true
        {{- end }}
  {{- end }}
  containers:
    - name: {{ $serviceName | quote }}
      image: {{ include "bg-open-wallet.imageRef" (dict "registry" $g.imageRegistry "environment" $g.environment "image" $svc.image "serviceName" $serviceName) | quote }}
      imagePullPolicy: {{ $g.imagePullPolicy | quote }}
      {{- with $svc.args }}
      args:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
      ports:
        - name: http
          containerPort: {{ int $svc.port }}
          protocol: TCP
        {{- if $svc.internalPort }}
        - name: internal-https
          containerPort: {{ int $svc.internalPort }}
          protocol: TCP
        {{- end }}
        {{- if $hasMetrics }}
        - name: metrics
          containerPort: {{ int $svc.metricsPort }}
          protocol: TCP
        {{- end }}
      env:
        {{- $env := include "bg-open-wallet.podEnv" . }}
        {{- $names := dict }}
        {{- range $entry := fromYamlArray $env }}
        {{- if hasKey $names $entry.name }}
        {{- fail (printf "Service %s has duplicate environment variable %s" $serviceName $entry.name) }}
        {{- end }}
        {{- $_ := set $names $entry.name true }}
        {{- end }}
        {{- $env }}
      {{- if or $svc.requiredEnv $svc.envFrom }}
      envFrom:
        {{- if $svc.requiredEnv }}
        - secretRef:
            name: {{ include "bg-open-wallet.envSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
            optional: false
        {{- end }}
        {{- with $svc.envFrom }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      {{- end }}
      livenessProbe:
        {{- if eq $probeType "tcpSocket" }}
        tcpSocket:
          port: http
        {{- else }}
        httpGet:
          path: {{ $svc.probes.livenessPath | quote }}
          port: http
          scheme: {{ $probeScheme | quote }}
        {{- end }}
        initialDelaySeconds: 15
        periodSeconds: 10
        timeoutSeconds: 3
        failureThreshold: 3
      readinessProbe:
        {{- if eq $probeType "tcpSocket" }}
        tcpSocket:
          port: http
        {{- else }}
        httpGet:
          path: {{ $svc.probes.readinessPath | quote }}
          port: http
          scheme: {{ $probeScheme | quote }}
        {{- end }}
        initialDelaySeconds: 10
        periodSeconds: 5
        timeoutSeconds: 3
        failureThreshold: 3
      startupProbe:
        {{- if eq $probeType "tcpSocket" }}
        tcpSocket:
          port: http
        {{- else }}
        httpGet:
          path: {{ $svc.probes.livenessPath | quote }}
          port: http
          scheme: {{ $probeScheme | quote }}
        {{- end }}
        periodSeconds: 5
        failureThreshold: 24
      resources:
        {{- toYaml $svc.resources | nindent 8 }}
      volumeMounts:
        - name: tmp
          mountPath: /tmp
        {{- if $svc.statefulSet }}
        - name: data
          mountPath: {{ $persistence.mountPath | quote }}
        {{- else }}
        - name: work
          mountPath: {{ printf "/var/lib/bgow/%s" $serviceName | quote }}
        {{- end }}
        {{- if $g.spire.enabled }}
        - name: spire-agent-socket
          mountPath: {{ $g.spire.socketDir | quote }}
          readOnly: true
        {{- end }}
        {{- if $svc.databaseAccess }}
        - name: postgres-ca
          mountPath: /etc/bgow/postgres-ca
          readOnly: true
        {{- end }}
        {{- if $tlsEnabled }}
        - name: tls
          mountPath: /etc/bgow/tls
          readOnly: true
        {{- end }}
        {{- if and $svc.archivePvc $svc.archivePvc.enabled }}
        {{- $archiveRoot := $svc.archivePvc.mountPath | trimSuffix "/" }}
        {{- range $archiveFile := ($svc.archivePvc.files | default list) }}
        - name: trust-archive
          mountPath: {{ printf "%s/%s" $archiveRoot $archiveFile | quote }}
          subPath: {{ $archiveFile | quote }}
          readOnly: true
        {{- end }}
        {{- end }}
        {{- $prodTemplate := eq (include "bg-open-wallet.environment" $g.environment) "production" }}
        {{- $protectedMounts := list }}
        {{- if and $prodTemplate (has $serviceName (list "witness-service" "transparency-service" "rp-registry")) }}
        {{- $protectedMounts = append $protectedMounts ($persistence.mountPath | default "") }}
        {{- end }}
        {{- range $mount := ($svc.secretMounts | default list) }}
        {{- if $protectedMounts }}
        {{- include "bg-open-wallet.validateNonPvcMount" (dict "serviceName" $serviceName "volumeName" (printf "secret-%s" $mount.name) "mountPath" $mount.mountPath "protectedPaths" $protectedMounts) }}
        {{- end }}
        - name: {{ printf "secret-%s" $mount.name | quote }}
          mountPath: {{ $mount.mountPath | quote }}
          {{- if $mount.subPath }}
          subPath: {{ $mount.subPath | quote }}
          {{- end }}
          readOnly: true
        {{- end }}
        {{- if $svc.hsmAccess }}
        - name: hsm-pkcs11-config
          mountPath: /etc/bgow/hsm
          readOnly: true
        - name: hsm-client
          mountPath: {{ $installRoot | quote }}
          readOnly: true
        - name: hsm-mtls-client
          mountPath: /etc/bgow/hsm-certs
          readOnly: true
        - name: hsm-pin
          mountPath: /run/secrets/hsm
          readOnly: true
        {{- end }}
  volumes:
    - name: tmp
      emptyDir:
        medium: Memory
        sizeLimit: 64Mi
    {{- if not $svc.statefulSet }}
    {{- if and (eq (include "bg-open-wallet.environment" $g.environment) "production") (has $serviceName (list "witness-service" "transparency-service" "rp-registry")) }}
    {{- fail (printf "Service %s cannot mount an ephemeral emptyDir work volume in production; set statefulSet: true" $serviceName) }}
    {{- end }}
    - name: work
      emptyDir:
        sizeLimit: 1Gi
    {{- end }}
    {{- if $g.spire.enabled }}
    - name: spire-agent-socket
      csi:
        driver: {{ $g.spire.csiDriver | quote }}
        readOnly: true
    {{- end }}
    {{- if $svc.databaseAccess }}
    - name: postgres-ca
      secret:
        secretName: {{ $g.postgres.caCertSecretName | quote }}
        defaultMode: 288 # 0440
    {{- end }}
    {{- if $tlsEnabled }}
    - name: tls
      secret:
        secretName: {{ include "bg-open-wallet.tlsSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
        defaultMode: 288 # 0440
    {{- end }}
    {{- if and $svc.archivePvc $svc.archivePvc.enabled }}
    - name: trust-archive
      persistentVolumeClaim:
        claimName: {{ tpl $svc.archivePvc.claimName $root | quote }}
        readOnly: true
    {{- end }}
    {{- $seenSecretVolumes := dict }}
    {{- range $mount := ($svc.secretMounts | default list) }}
    {{- $resolvedSecret := tpl $mount.secretName $root }}
    {{- if hasKey $seenSecretVolumes $mount.name }}
    {{- if ne (get $seenSecretVolumes $mount.name) $resolvedSecret }}
    {{- fail (printf "Service %s secretMounts volume %q references conflicting secrets %q and %q" $serviceName $mount.name (get $seenSecretVolumes $mount.name) $resolvedSecret) }}
    {{- end }}
    {{- else }}
    {{- $_ := set $seenSecretVolumes $mount.name $resolvedSecret }}
    - name: {{ printf "secret-%s" $mount.name | quote }}
      secret:
        secretName: {{ $resolvedSecret | quote }}
        defaultMode: 288 # 0440
    {{- end }}
    {{- end }}
    {{- if $svc.hsmAccess }}
    - name: hsm-pkcs11-config
      configMap:
        name: {{ include "bg-open-wallet.hsmConfigMapName" (dict "root" $root "serviceName" $serviceName) | quote }}
        defaultMode: 288 # 0440
    - name: hsm-client
      emptyDir:
        medium: Memory
        sizeLimit: 256Mi
    {{- if $cloudhsm }}
    - name: hsm-cluster-ca
      secret:
        secretName: {{ required (printf "global.hsm%s.clusterCaSecretName is required" (ternary ".witness" "" (eq $cluster "witness"))) $hsmCluster.clusterCaSecretName | quote }}
        defaultMode: 288 # 0440
    {{- end }}
    - name: hsm-mtls-client
      secret:
        secretName: {{ include "bg-open-wallet.hsmMtlsSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
        defaultMode: 288 # 0440
    - name: hsm-pin
      secret:
        secretName: {{ include "bg-open-wallet.hsmPinSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
        defaultMode: 288 # 0440
    {{- end }}
{{- end -}}

{{- define "bg-open-wallet.podEnv" -}}
{{- $root := .root -}}
{{- $serviceName := .serviceName -}}
{{- $svc := .svc -}}
{{- $g := $root.Values.global -}}
{{- $cluster := include "bg-open-wallet.hsmClusterName" (dict "svc" $svc) -}}
{{- $disabledHosts := include "bg-open-wallet.disabledServiceHosts" $root | fromJson }}
        - name: BGOW_ENVIRONMENT
          value: {{ $g.environment | quote }}
        - name: BGOW_SERVICE_NAME
          value: {{ $serviceName | quote }}
        - name: TZ
          value: {{ $g.timezone | quote }}
        {{- if $g.spire.enabled }}
        - name: SPIFFE_ENDPOINT_SOCKET
          value: {{ printf "unix://%s" $g.spire.socketPath | quote }}
        - name: SPIFFE_TRUST_DOMAIN
          value: {{ $g.spire.trustDomain | quote }}
        {{- end }}
        {{- if $svc.databaseAccess }}
        {{- $db := $svc.database | default dict }}
        {{- if not (or $db.jdbcUrlEnv $db.r2dbcUrlEnv) }}
        {{- fail (printf "Service %s sets databaseAccess=true but declares no database.jdbcUrlEnv/r2dbcUrlEnv (the service's own variable names)" $serviceName) }}
        {{- end }}
        {{- if not (and $db.userEnv $db.passwordEnv) }}
        {{- fail (printf "Service %s sets databaseAccess=true but declares no database.userEnv/passwordEnv" $serviceName) }}
        {{- end }}
        {{- $pgHost := include "bg-open-wallet.postgresHost" $root }}
        {{- $dbName := printf "%s%s" $g.postgres.databasePrefix ($serviceName | replace "-" "_") }}
        {{- if $db.jdbcUrlEnv }}
        - name: {{ $db.jdbcUrlEnv | quote }}
          value: {{ printf "jdbc:postgresql://%s:%v/%s?sslmode=%s&sslrootcert=/etc/bgow/postgres-ca/ca.crt" $pgHost $g.postgres.port $dbName $g.postgres.tlsMode | quote }}
        {{- end }}
        {{- if $db.r2dbcUrlEnv }}
        - name: {{ $db.r2dbcUrlEnv | quote }}
          value: {{ printf "r2dbc:postgresql://%s:%v/%s?sslMode=%s&sslRootCert=/etc/bgow/postgres-ca/ca.crt" $pgHost $g.postgres.port $dbName $g.postgres.tlsMode | quote }}
        {{- end }}
        - name: {{ $db.userEnv | quote }}
          valueFrom:
            secretKeyRef:
              name: {{ include "bg-open-wallet.dbCredSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
              key: username
        - name: {{ $db.passwordEnv | quote }}
          valueFrom:
            secretKeyRef:
              name: {{ include "bg-open-wallet.dbCredSecretName" (dict "root" $root "serviceName" $serviceName) | quote }}
              key: password
        {{- end }}
        {{- if $svc.hsmAccess }}
        - name: BGOW_HSM_MODE
          value: "pkcs11"
        - name: BGOW_HSM_PROVIDER
          value: {{ $g.hsm.provider | quote }}
        - name: BGOW_HSM_CLUSTER
          value: {{ $cluster | quote }}
        {{- if eq $cluster "witness" }}
        # AWS CloudHSM Client SDK 5 signs Ed25519 via vendor mechanism CKM_CLOUDHSM_EDDSA;
        # partitioned PKCS#11 v3.0 HSMs use standard CKM_EDDSA.
        - name: BGOW_HSM_EDDSA_MECHANISM
          value: {{ ternary "CKM_CLOUDHSM_EDDSA" "CKM_EDDSA" (eq $g.hsm.provider "cloudhsm") | quote }}
        {{- end }}
        # Read by the OPS-KEYS broker (SoftHsmToken.ModuleSelection): "true" refuses an absent or
        # SoftHSM PKCS#11 library even outside production (defense in depth next to BGOW_ENVIRONMENT).
        - name: BGOW_HSM_FORBID_SOFTHSM
          value: "true"
        - name: BGOW_HSM_PKCS11_CONFIG_DIR
          value: /etc/bgow/hsm
        {{- $firstSlot := first $svc.hsmSlots }}
        - name: BGOW_HSM_PKCS11_CONFIG
          value: {{ printf "/etc/bgow/hsm/pkcs11-%s.cfg" $firstSlot.name | quote }}
        {{- range $slot := $svc.hsmSlots }}
        - name: {{ printf "BGOW_HSM_PKCS11_CONFIG_%s" ($slot.name | upper | replace "-" "_") | quote }}
          value: {{ printf "/etc/bgow/hsm/pkcs11-%s.cfg" $slot.name | quote }}
        {{- end }}
        - name: BGOW_HSM_PKCS11_LIBRARY
          value: {{ $g.hsm.libraryPath | quote }}
        - name: BGOW_HSM_MTLS_CERT_DIR
          value: /etc/bgow/hsm-certs
        - name: BGOW_HSM_PIN_FILE
          value: /run/secrets/hsm/pin
        {{- end }}
        {{- $selfcare := index $root.Values.services "selfcare-portal" | default dict }}
        {{- $selfcareHost := ($selfcare.ingress | default dict).host }}
        {{- if eq $serviceName "wallet-provider" }}
        {{- if ne ($svc.trustedProxyCidrsEnv | default "") "BGOW_WP_TRUSTED_PROXY_CIDRS" }}
        {{- fail "Service wallet-provider trustedProxyCidrsEnv must be BGOW_WP_TRUSTED_PROXY_CIDRS" }}
        {{- end }}
        {{- if eq $g.environment "production" }}
        {{- $label := "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" }}
        {{- if not (and (kindIs "string" $selfcareHost) (le (len $selfcareHost) 253) (regexMatch (printf "^(%s[.])+%s$" $label $label) $selfcareHost) (regexMatch "[a-z]" (last (splitList "." $selfcareHost))) (not (hasSuffix ".test" $selfcareHost))) }}
        {{- fail "Service wallet-provider requires BGOW_SELFCARE_HOST to be a valid non-.test DNS hostname in production (services.selfcare-portal.ingress.host)" }}
        {{- end }}
        {{- end }}
        {{- end }}
        {{- if and $selfcareHost (has $serviceName (list "selfcare-portal" "wallet-provider")) }}
        - name: BGOW_SELFCARE_HOST
          value: {{ $selfcareHost | quote }}
        {{- end }}
        {{- if and (eq $serviceName "selfcare-portal") (ne ($svc.trustedProxyCidrsEnv | default "") "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR") }}
        {{- fail "Service selfcare-portal trustedProxyCidrsEnv must be BGOW_SELFCARE_TRUSTED_INGRESS_CIDR" }}
        {{- end }}
        {{- if $svc.trustedProxyCidrsEnv }}
        {{- $proxyCidrs := ($g.ingress | default dict).trustedProxyCidrs | default list }}
        {{- if and $g.ingress.enabled $svc.ingress $svc.ingress.exposed (not $proxyCidrs) }}
        {{- fail (printf "Service %s is exposed through the ingress; global.ingress.trustedProxyCidrs must not be empty" $serviceName) }}
        {{- end }}
        # Publish the direct ingress peers for launchers that validate forwarded client addresses.
        - name: {{ $svc.trustedProxyCidrsEnv | quote }}
          {{- if eq $serviceName "selfcare-portal" }}
          {{- $cidr := $g.ingress.selfcareTrustedProxyCidr | default "" }}
          {{- if and $g.ingress.enabled $svc.ingress.exposed }}
          {{- if or (not $cidr) (hasSuffix "/0" $cidr) }}
          {{- fail "global.ingress.selfcareTrustedProxyCidr must be one IPv4 CIDR covering the ingress peers" }}
          {{- end }}
          {{- $network := include "bg-open-wallet.ipv4Network" $cidr | splitList "," }}
          {{- $start := int64 (first $network) }}
          {{- $end := add $start (int64 (last $network)) }}
          {{- range $peer := $proxyCidrs }}
          {{- $peerNetwork := include "bg-open-wallet.ipv4Network" $peer | splitList "," }}
          {{- $peerStart := int64 (first $peerNetwork) }}
          {{- $peerEnd := add $peerStart (int64 (last $peerNetwork)) }}
          {{- if or (lt $peerStart $start) (gt $peerEnd $end) }}
          {{- fail "global.ingress.selfcareTrustedProxyCidr must be one IPv4 CIDR covering the ingress peers" }}
          {{- end }}
          {{- end }}
          {{- end }}
          value: {{ $cidr | quote }}
          {{- else }}
          value: {{ join "," $proxyCidrs | quote }}
          {{- end }}
        {{- end }}
        {{- $prod := eq (include "bg-open-wallet.environment" $g.environment) "production" }}
        {{- $persistentEnvs := (include "bg-open-wallet.persistentPathEnvNames" $serviceName | fromJson).names | default list }}
        {{- $persistentSeen := dict }}
        {{- $persistentNormalized := dict }}
        {{- $mountPath := ($svc.persistence | default dict).mountPath }}
        {{- $listenerEnv := include "bg-open-wallet.listenerEnvName" $serviceName }}
        {{- $listenerSeen := false }}
        {{- range $name, $value := ($svc.env | default dict) }}
        {{- $resolved := tpl (toString $value) $root }}
        {{- if and $listenerEnv (eq $name $listenerEnv) }}
        {{- include "bg-open-wallet.validateListenerEnv" (dict "serviceName" $serviceName "envName" $name "value" $resolved "port" $svc.port) }}
        {{- $listenerSeen = true }}
        {{- end }}
        {{- if and $prod (has $name $persistentEnvs) }}
        {{- include "bg-open-wallet.validatePersistentPath" (dict "serviceName" $serviceName "envName" $name "value" $resolved "mountPath" $mountPath) }}
        {{- $normVal := clean $resolved }}
        {{- if and (eq $serviceName "rp-registry") (hasKey $persistentNormalized $normVal) (ne (get $persistentNormalized $normVal) $name) }}
        {{- fail (printf "Service %s persistent path envs %s and %s must be distinct (both resolve to %q)" $serviceName (get $persistentNormalized $normVal) $name $normVal) }}
        {{- end }}
        {{- $_ := set $persistentNormalized $normVal $name }}
        {{- $_ := set $persistentSeen $name true }}
        {{- end }}
        {{- include "bg-open-wallet.validateUpstream" (dict "serviceName" $serviceName "disabledHosts" $disabledHosts "value" $resolved) }}
        - name: {{ $name | quote }}
          value: {{ $resolved | quote }}
        {{- end }}
        {{- with $svc.extraEnv }}
        {{- range . }}
        {{- if hasKey . "value" }}
        {{- if not (kindIs "string" .value) }}
        {{- fail (printf "Service %s extraEnv %s value must be a string (got %T)" $serviceName .name .value) }}
        {{- end }}
        {{- if and $listenerEnv (eq .name $listenerEnv) }}
        {{- include "bg-open-wallet.validateListenerEnv" (dict "serviceName" $serviceName "envName" .name "value" .value "port" $svc.port) }}
        {{- $listenerSeen = true }}
        {{- end }}
        {{- if and $prod (has .name $persistentEnvs) }}
        {{- include "bg-open-wallet.validatePersistentPath" (dict "serviceName" $serviceName "envName" .name "value" .value "mountPath" $mountPath) }}
        {{- $normVal := clean .value }}
        {{- if and (eq $serviceName "rp-registry") (hasKey $persistentNormalized $normVal) (ne (get $persistentNormalized $normVal) .name) }}
        {{- fail (printf "Service %s persistent path envs %s and %s must be distinct (both resolve to %q)" $serviceName (get $persistentNormalized $normVal) .name $normVal) }}
        {{- end }}
        {{- $_ := set $persistentNormalized $normVal .name }}
        {{- $_ := set $persistentSeen .name true }}
        {{- end }}
        {{- include "bg-open-wallet.validateUpstream" (dict "serviceName" $serviceName "disabledHosts" $disabledHosts "value" .value) }}
        {{- else if and $listenerEnv (eq .name $listenerEnv) }}
        {{- fail (printf "Service %s listener env %s must specify a literal value matching port %v" $serviceName .name $svc.port) }}
        {{- else if and $prod (has .name $persistentEnvs) }}
        {{- fail (printf "Service %s persistent path env %s must specify a literal value inside persistence.mountPath %v" $serviceName .name $mountPath) }}
        {{- end }}
        {{- end }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
        {{- if and $listenerEnv (not $listenerSeen) }}
        {{- fail (printf "Service %s must set listener env %s to match configured port %v" $serviceName $listenerEnv $svc.port) }}
        {{- end }}
        {{- if $prod }}
        {{- range $reqPathEnv := $persistentEnvs }}
        {{- if not (hasKey $persistentSeen $reqPathEnv) }}
        {{- fail (printf "Service %s must set persistent path env %s inside persistence.mountPath %v" $serviceName $reqPathEnv $mountPath) }}
        {{- end }}
        {{- end }}
        {{- end }}
{{- end -}}
