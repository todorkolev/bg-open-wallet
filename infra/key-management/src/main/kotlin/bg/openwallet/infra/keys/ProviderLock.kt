package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

enum class RuntimePinId {
    OPENBAO_IMAGE,
    SOFTHSM2_IMAGE,
    SOFTHSM2_PKCS11_MODULE,
    OPENBAO_KMS_PKCS11_PLUGIN,
}

data class RuntimePin(val id: RuntimePinId, val sha256: String)

data class Admission(val accepted: Boolean)

object Digests {
    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it) }

    fun isResolvedSha256(value: String): Boolean =
        Regex("^[0-9a-f]{64}$").matches(value) && value.any { it != '0' }
}

/** Creates provider-lock bytes only from a canonically accepted transport input; it writes neither lock. */
class ProviderLockMaterializer(
    private val providerSchema: JsonObject,
    private val transportSchema: JsonObject,
    private val transportRoot: TransportRootProjection,
) {
    fun materialize(baselineBytes: ByteArray, transportLockBytes: ByteArray, pins: List<RuntimePin>): ByteArray {
        validateTransportInput(baselineBytes, transportLockBytes)
        require(pins.map { it.id }.toSet() == RuntimePinId.entries.toSet()) { "all exact provider pin classes are required" }
        require(pins.map { it.id }.distinct().size == pins.size) { "duplicate runtime pin" }
        pins.forEach { pin ->
            require(Digests.isResolvedSha256(pin.sha256)) { "unresolved runtime pin digest" }
        }
        val properties = providerSchema.members.getValue("properties").objectValue()
        fun constant(name: String): JsonValue = properties.members.getValue(name).objectValue().members.getValue("const")
        val runtimePins = JsonArray(pins.sortedBy { it.id.name }.mapTo(mutableListOf()) { pin ->
            JsonObject(linkedMapOf(
                "pin_id" to JsonString(pin.id.name),
                "sha256" to JsonString(pin.sha256),
                "state" to JsonString("RESOLVED"),
            ))
        })
        val document = JsonObject(linkedMapOf(
            "schema_version" to constant("schema_version"),
            "profile_id" to constant("profile_id"),
            "execution_overlay" to constant("execution_overlay"),
            "owner_task" to constant("owner_task"),
            "status" to constant("status"),
            "baseline_versions_lock_sha256" to JsonString(Digests.sha256(baselineBytes)),
            "provider_profile_id" to constant("provider_profile_id"),
            "transport_lock_sha256" to JsonString(Digests.sha256(transportLockBytes)),
            "runtime_pins" to runtimePins,
            "stage_ownership" to constant("stage_ownership"),
            "negative_oracle_registry" to constant("negative_oracle_registry"),
            "runtime_test_registry" to constant("runtime_test_registry"),
        ))
        return CanonicalJson.bytes(document)
    }

    private fun validateTransportInput(baselineBytes: ByteArray, transportLockBytes: ByteArray) {
        require(transportLockBytes.size <= 33_554_432) { "transport lock is too large" }
        val transport = StrictJson.parse(transportLockBytes)
        require(CanonicalJson.bytes(transport).contentEquals(transportLockBytes)) { "transport lock is not canonical JCS" }
        val lock = transport.objectValue()
        require(JsonSchema(transportSchema).validate(lock).isEmpty()) { "transport lock schema mismatch" }
        require(lock.string("baseline_versions_lock_sha256") == Digests.sha256(baselineBytes)) {
            "transport baseline binding mismatch"
        }
        require(lock.string("transport_root_der_sha256") == transportRoot.derSha256) {
            "transport root DER binding mismatch"
        }
        require(lock.string("transport_root_spki_sha256") == transportRoot.spkiSha256) {
            "transport root SPKI binding mismatch"
        }
        listOf(
            "baseline_versions_lock_sha256",
            "transport_root_der_sha256",
            "transport_root_spki_sha256",
            "edge_image_manifest_sha256",
            "coredns_image_manifest_sha256",
            "openssl_provider_module_sha256",
        ).forEach { name ->
            require(Digests.isResolvedSha256(lock.string(name))) { "unresolved transport digest" }
        }
    }

    private fun JsonObject.string(name: String): String = members.getValue(name).stringValue()
}

class ProviderLockAdmission(
    private val repositoryRoot: Path,
    private val transportRoot: TransportRootProjection? = null,
) {
    private val providerPath = repositoryRoot.resolve("infra/key-management/locks/synthetic-key-provider-v1.lock.json")
    private val providerSchemaPath = repositoryRoot.resolve(
        "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json",
    )
    private val transportPath = repositoryRoot.resolve("infra/platform/local/locks/synthetic-run-transport-v1.lock.json")
    private val transportSchemaPath = repositoryRoot.resolve(
        "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
    )
    private val baselinePath = repositoryRoot.resolve("baseline/versions.lock")

    fun admit(): Admission {
        if (!Files.isRegularFile(providerPath) || !Files.isRegularFile(transportPath)) return Admission(false)
        return try {
            val providerBytes = Files.readAllBytes(providerPath)
            val transportBytes = Files.readAllBytes(transportPath)
            val baselineBytes = Files.readAllBytes(baselinePath)
            val provider = strictCanonical(providerBytes, providerSchemaPath)
            val transport = strictCanonical(transportBytes, transportSchemaPath)
            if (!providerDigestBindings(provider, baselineBytes, transportBytes)) return Admission(false)
            if (!transportDigestBindings(transport, baselineBytes)) return Admission(false)
            Admission(true)
        } catch (_: Exception) {
            Admission(false)
        }
    }

    private fun strictCanonical(bytes: ByteArray, schemaPath: Path): JsonObject {
        require(bytes.size <= 33_554_432) { "owner lock is too large" }
        val instance = StrictJson.parse(bytes)
        require(CanonicalJson.bytes(instance).contentEquals(bytes)) { "owner lock is not canonical JCS" }
        val schema = JsonSchema.parse(Files.readAllBytes(schemaPath))
        require(schema.validate(instance).isEmpty()) { "owner lock schema mismatch" }
        return instance.objectValue()
    }

    private fun providerDigestBindings(lock: JsonObject, baseline: ByteArray, transport: ByteArray): Boolean {
        if (!lock.hasResolvedDigests("baseline_versions_lock_sha256", "transport_lock_sha256")) return false
        if (lock.string("baseline_versions_lock_sha256") != Digests.sha256(baseline)) return false
        if (lock.string("transport_lock_sha256") != Digests.sha256(transport)) return false
        val pins = lock.members.getValue("runtime_pins").arrayValue().values.map { row ->
            row.objectValue()
        }
        if (pins.any { !Digests.isResolvedSha256(it.string("sha256")) }) return false
        val pinIds = pins.map { it.string("pin_id") }
        if (pinIds.toSet() != RuntimePinId.entries.map { it.name }.toSet() || pinIds.size != pinIds.toSet().size) return false
        return true
    }

    private fun transportDigestBindings(lock: JsonObject, baseline: ByteArray): Boolean {
        if (!lock.hasResolvedDigests(
                "baseline_versions_lock_sha256",
                "transport_root_der_sha256",
                "transport_root_spki_sha256",
                "edge_image_manifest_sha256",
                "coredns_image_manifest_sha256",
                "openssl_provider_module_sha256",
            )
        ) return false
        if (lock.string("baseline_versions_lock_sha256") != Digests.sha256(baseline)) return false
        val root = transportRoot ?: return false
        if (lock.string("transport_root_der_sha256") != root.derSha256) return false
        if (lock.string("transport_root_spki_sha256") != root.spkiSha256) return false
        return true
    }

    private fun JsonObject.string(name: String): String = members.getValue(name).stringValue()

    private fun JsonObject.hasResolvedDigests(vararg names: String): Boolean =
        names.all { name -> Digests.isResolvedSha256(string(name)) }
}
