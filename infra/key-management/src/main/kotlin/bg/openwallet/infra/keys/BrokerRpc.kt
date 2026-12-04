package bg.openwallet.infra.keys

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/** One bounded request per mutually authenticated TLS 1.3 connection. No SVID assertion is on the wire. */
class RemoteKeyBrokerClient(
    private val tls: SSLContext,
    private val address: InetSocketAddress,
    private val serverSpiffeId: String,
) : OpaqueKeyOperations, TemporalRunOperations {
    private fun <T> call(
        svid: WorkloadSvid?,
        operation: Int,
        write: DataOutputStream.() -> Unit,
        read: DataInputStream.() -> T,
    ): T {
        val socket = tls.socketFactory.createSocket() as SSLSocket
        // Total deadline for the whole exchange (connect, handshake, request, response): the
        // per-read soTimeout alone lets a slow-drip broker hold the caller indefinitely.
        val deadline = RPC_DEADLINE_TIMER.schedule({
            try { socket.close() } catch (_: IOException) { }
        }, RPC_REQUEST_DEADLINE_MILLIS, TimeUnit.MILLISECONDS)
        try { socket.use {
            it.enabledProtocols = arrayOf("TLSv1.3")
            it.soTimeout = 10_000
            it.connect(address, 10_000)
            it.startHandshake()
            val local = it.session.localCertificates?.firstOrNull() as? X509Certificate
                ?: throw IOException("mTLS client certificate missing")
            if (svid != null && !local.encoded.contentEquals(svid.certificateChainDer().firstOrNull())) {
                throw IOException("caller SVID differs from the mTLS certificate")
            }
            val server = it.session.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw IOException("mTLS broker certificate missing")
            if (!server.hasOnlySpiffeId(serverSpiffeId)) throw IOException("wrong broker identity")
            val output = DataOutputStream(it.outputStream)
            output.writeInt(WIRE_MAGIC)
            output.writeByte(operation)
            output.run(write)
            output.flush()
            val input = DataInputStream(it.inputStream)
            return when (input.readUnsignedByte()) {
                0 -> input.run(read)
                1 -> throw KeyBrokerRefusalException(KeyBrokerRefusalReason.valueOf(input.readUTF()))
                else -> throw IOException("broker protocol failure")
            }
        } } finally {
            deadline.cancel(false)
        }
    }

    override fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) =
        call(svid, 1, { writeKeyRequest(keyId, purpose, domain); writeBounded(payload) }, { readSignature() })

    override fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) =
        call(svid, 2, { writeKeyRequest(keyId, purpose, domain); writeBounded(payload) }, { readBounded() })

    override fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) =
        call(svid, 28, { writeKeyRequest(keyId, purpose, domain); writeBounded(payload) }, {
            val count = readUnsignedByte()
            if (count !in 1..2) throw IOException("invalid MAC lookup tag count")
            (0 until count).map { readBounded(MAC_TAG_BYTES).also { tag -> if (tag.size != MAC_TAG_BYTES) throw IOException("invalid MAC tag length") } }
        })

    override fun wrap(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        plaintext: java.io.InputStream,
        expectedPlaintextSha256: String,
        maximumPlaintextBytes: Long,
    ): OpaqueWrappedObject {
        require(maximumPlaintextBytes in 1..MAX_BYTES.toLong())
        val bytes = plaintext.readNBytes(maximumPlaintextBytes.toInt() + 1)
        if (bytes.size > maximumPlaintextBytes) throw KeyBrokerRefusalException(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
        return call(svid, 3, {
            writeKeyRequest(keyId, purpose, domain)
            writeBounded(authenticatedData, MAX_AAD_BYTES); writeBounded(bytes)
            writeUTF(expectedPlaintextSha256); writeLong(maximumPlaintextBytes)
        }, { readWrapped() })
    }

    override fun unwrap(
        svid: WorkloadSvid,
        wrapped: OpaqueWrappedObject,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        maximumPlaintextBytes: Long,
    ) = call(svid, 4, {
        writeWrapped(wrapped); writeUTF(purpose); writeUTF(domain)
        writeBounded(authenticatedData, MAX_AAD_BYTES); writeLong(maximumPlaintextBytes)
    }, { readBounded() })

    override fun destroyForCryptoErasure(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) =
        call(svid, 5, { writeKeyRequest(keyId, purpose, domain) }, { readBoolean() })

    override fun rotateEnvelope(svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
                                approvals: Set<Approval>) =
        call(svid, 12, {
            writeKeyRequest(keyId, purpose, domain); writeApprovals(approvals)
        }, { readUTF() })

    override fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>) =
        call(svid, 6, { writeUTF(keyId); writeUTF(domain); writeApprovals(approvals) }, { readBoolean() })

    override fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>) =
        call(svid, 7, { writeUTF(keyId); writeUTF(domain); writeApprovals(approvals) }, { readBoolean() })

    override fun status(keyId: String): KeyStatus? = call(
        null, 8, { writeUTF(keyId) },
        { readUTF().takeIf(String::isNotEmpty)?.let(KeyStatus::valueOf) },
    )

    override fun agreementPublic(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        expectedPartyV: ByteArray, advertisedEnc: Set<String>,
    ) = call(svid, 9, {
        require(advertisedEnc.size in 1..2 && advertisedEnc.all { it in setOf("A128GCM", "A256GCM") })
        writeKeyRequest(keyId, purpose, domain)
        writeBounded(expectedPartyV, MAX_PARTY_V_BYTES)
        writeByte(advertisedEnc.size)
        advertisedEnc.sorted().forEach { writeUTF(it) }
    }, {
        OpaqueAgreementPublic(readUTF(), readBounded(), readBounded())
    })

    override fun decryptAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, compactJwe: ByteArray,
    ) = call(svid, 10, { writeKeyRequest(keyId, purpose, domain); writeBounded(compactJwe) }, { readBounded() })

    override fun finishAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, ciphertextDigestHex: String,
    ) = call(svid, 11, { writeKeyRequest(keyId, purpose, domain); writeUTF(ciphertextDigestHex) }, { readBoolean() })

    override fun prepareProspective(svid: WorkloadSvid, horizon: RunHorizon, lockSha256: String) =
        call(svid, 13, {
            writeUTF(horizon.profileId); writeUTF(horizon.executionOverlay); writeUTF(horizon.runId)
            writeUTF(horizon.generatedAt.toString()); writeUTF(horizon.runStart.toString())
            writeUTF(horizon.expiresAt.toString()); writeUTF(lockSha256)
        }, { readBoolean() })

    override fun preparedPublic(svid: WorkloadSvid, keyId: String) =
        call(svid, 18, { writeUTF(keyId) }, { readPrepared() })

    override fun bindBootstrapInputs(svid: WorkloadSvid, inputs: BootstrapInputs) =
        call(svid, 14, {
            writeUTF(inputs.signerVersionId); writeBounded(inputs.signerSpki)
            writeUTF(inputs.trustRootRowsSha256); writeUTF(inputs.lockSha256)
            for (name in GENESIS_NAMES) writeUTF(inputs.sequenceZeroDigests[name] ?: "")
        }, { readBoolean() })

    override fun signBootstrap(svid: WorkloadSvid, payload: ByteArray) =
        call(svid, 15, { writeBounded(payload) }, { readAscii() })

    override fun retireBootstrap(svid: WorkloadSvid, compactJws: String) =
        call(svid, 16, { writeAscii(compactJws) }, { readBoolean() })

    override fun acceptBootstrap(svid: WorkloadSvid, compactJws: String) =
        call(svid, 17, { writeAscii(compactJws) }, { readBoolean() })

    override fun stageTrustNext(svid: WorkloadSvid) =
        call(svid, 19, {}, { readPrepared() })

    override fun recordInitialProjection(svid: WorkloadSvid, compactJws: String) =
        call(svid, 20, { writeAscii(compactJws) }, { readBoolean() })

    override fun cutoverTrust(svid: WorkloadSvid, expectedVersionId: String) =
        call(svid, 21, { writeUTF(expectedVersionId) }, { readBoolean() })

    override fun finalSign(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
        val copiedPayload = boundedFinalPayloads(listOf(payload), domain).single()
        return call(svid, 22, {
            writeUTF(keyId); writeUTF(keyVersionId); writeUTF(purpose); writeUTF(domain); writeBounded(copiedPayload)
        }, { readSignature() })
    }

    override fun finalSignSet(svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String,
        domain: String, payloads: List<ByteArray>): List<OpaqueSignature> =
        callFinalSet(svid, keyId, keyVersionId, purpose, domain, payloads, null)

    override fun finalSignPidSet(svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String,
        domain: String, payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate): List<OpaqueSignature> =
        callFinalSet(svid, keyId, keyVersionId, purpose, domain, payloads, snapshot)

    private fun callFinalSet(svid: WorkloadSvid, keyId: String, version: String, purpose: String, domain: String,
        payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate?): List<OpaqueSignature> {
        val copiedPayloads = boundedFinalPayloads(payloads, domain)
        val snapshotFrames = snapshot?.frames
        val payloadLimit = finalPayloadLimit(domain)
        // The template owns its header and fragments. The wire uses only its copied frames.
        require(snapshot == null || snapshot.validFor(copiedPayloads.size))
        val expected = copiedPayloads.size + if (snapshotFrames == null) 0 else 1
        return call(svid, if (snapshot == null) 30 else 31, {
            writeUTF(keyId); writeUTF(version); writeUTF(purpose); writeUTF(domain); writeInt(copiedPayloads.size)
            copiedPayloads.forEach { writeBounded(it, payloadLimit) }
            snapshotFrames?.forEach { writeBounded(it, MAX_FINAL_HEAD_BYTES) }
        }, {
            if (readInt() != expected) throw IOException("invalid final signature count")
            List(expected) { OpaqueSignature(readUTF(), readBounded(128), readBounded(1_024)) }
        })
    }

    override fun recordPublishedPidSnapshot(svid: WorkloadSvid, compactJws: String) =
        call(svid, 32, { writeAscii(compactJws, MAX_FINAL_HEAD_BYTES) }, { readBoolean() })

    override fun retainSignedReference(svid: WorkloadSvid, compactProof: String) =
        call(svid, 23, { writeAscii(compactProof) }, { readBoolean() })

    override fun canRemoveVerification(svid: WorkloadSvid, keyVersionId: String) =
        call(svid, 24, { writeUTF(keyVersionId) }, { readBoolean() })

    override fun acceptTimeAnchor(svid: WorkloadSvid, compactAnchor: String) =
        call(svid, 25, { writeAscii(compactAnchor) }, { readBoolean() })

    override fun acceptTimeChain(svid: WorkloadSvid, compactAnchors: List<String>) =
        call(svid, 27, {
            require(compactAnchors.size in 1..MAX_CHAIN_LINKS && compactAnchors.sumOf { it.length } <= MAX_CHAIN_BYTES)
            writeInt(compactAnchors.size)
            compactAnchors.forEach {
                require(it.length <= MAX_LINK_BYTES)
                writeAscii(it)
            }
        }, { readBoolean() })

    override fun signGenesis(svid: WorkloadSvid, artefactId: String, payload: ByteArray) =
        call(svid, 26, { writeUTF(artefactId); writeBounded(payload) }, { readAscii() })

    override fun signRunCertificate(svid: WorkloadSvid, subjectKeyId: String, subjectSpki: ByteArray,
        tbsCertificate: ByteArray) =
        call(svid, 29, { writeUTF(subjectKeyId); writeBounded(subjectSpki); writeBounded(tbsCertificate) },
            { readBounded(MAX_TEMPORAL_BYTES) })

}

/** The backend is injected by the runtime entry point; this transport contains no key material. */
class BrokerRpcServer(
    tls: SSLContext,
    address: InetSocketAddress,
    private val operations: OpaqueKeyOperations,
    private val requestDeadlineMillis: Long = RPC_REQUEST_DEADLINE_MILLIS,
) : AutoCloseable {
    private val socket = tls.serverSocketFactory.createServerSocket() as SSLServerSocket
    // Admission bounds submitted work and tracks sockets that must be closed on shutdown.
    private val active = mutableSetOf<SSLSocket>()
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val running = AtomicBoolean(true)

    init {
        require(requestDeadlineMillis in 1..RPC_REQUEST_DEADLINE_MILLIS) { "broker request deadline out of range" }
        socket.needClientAuth = true
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.bind(address)
    }

    fun localPort(): Int = socket.localPort

    fun serve() {
        while (running.get()) {
            val peer = try { socket.accept() as SSLSocket } catch (failure: IOException) {
                if (!running.get()) return
                throw failure
            }
            val admitted = synchronized(active) {
                if (!running.get() || active.size >= MAX_CONNECTIONS) {
                    false
                } else {
                    active.add(peer)
                    executor.execute { servePeer(peer) }
                    true
                }
            }
            if (!admitted) closePeer(peer)
        }
    }

    private fun servePeer(peer: SSLSocket) {
        // Total request deadline (handshake, request, operation, response). soTimeout bounds only
        // each blocking read, so a peer dripping one byte per read could otherwise hold one of the
        // MAX_CONNECTIONS admission slots indefinitely.
        val deadline = RPC_DEADLINE_TIMER.schedule({ closePeer(peer) }, requestDeadlineMillis, TimeUnit.MILLISECONDS)
        try {
            peer.use { handle(it) }
        } catch (_: Exception) {
            // A malformed, unauthenticated, or failing peer operation (including checked
            // exceptions from PKCS#11/crypto providers) cannot stop the broker listener.
        } catch (_: StackOverflowError) {
            // Request parsing rejects excessive nesting.
        } finally {
            deadline.cancel(false)
            synchronized(active) { active.remove(peer) }
        }
    }

    private fun closePeer(peer: SSLSocket) {
        try { peer.close() } catch (_: IOException) { }
    }

    private fun handle(peer: SSLSocket) {
        peer.enabledProtocols = arrayOf("TLSv1.3")
        peer.soTimeout = 10_000
        peer.startHandshake()
        val svid = WorkloadSvid(peer.session.peerCertificates.map {
            (it as? X509Certificate)?.encoded ?: throw IOException("non-X509 peer certificate")
        })
        val input = DataInputStream(peer.inputStream)
        val output = DataOutputStream(peer.outputStream)
        if (input.readInt() != WIRE_MAGIC) throw IOException("broker protocol version mismatch")
        // Authorization order, every arm: the fixed-size request header (key identifiers or no fields
        // at all) is read, the caller is authorized, and only then is any variable-length payload read.
        // Arms with no payload beyond bounded identifiers and approvals authorize inside the backend.
        try {
            val response = ByteArrayOutputStream()
            val result = DataOutputStream(response)
            when (val operation = input.readUnsignedByte()) {
                1 -> {
                    val key = input.readKeyRequest { requireSignAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    result.writeSignature(operations.sign(svid, key.keyId, key.purpose, key.domain, input.readBounded()))
                }
                2 -> {
                    val key = input.readKeyRequest { requireMacAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    result.writeBounded(operations.mac(svid, key.keyId, key.purpose, key.domain, input.readBounded()))
                }
                3 -> {
                    val key = input.readKeyRequest { requireWrapAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    val aad = input.readBounded(MAX_AAD_BYTES)
                    val plaintext = input.readBounded()
                    val expectedSha = input.readUTF()
                    val maxBytes = input.readLong()
                    result.writeWrapped(operations.wrap(svid, key.keyId, key.purpose, key.domain, aad,
                        ByteArrayInputStream(plaintext), expectedSha, maxBytes))
                }
                4 -> {
                    val logicalKeyId = input.readUTF()
                    val keyVersionId = input.readUTF()
                    preReadAuthorizer()?.requireUnwrapAuthorised(svid, logicalKeyId)
                    val wrapped = input.readWrappedBody(logicalKeyId, keyVersionId)
                    result.writeBounded(operations.unwrap(svid, wrapped, input.readUTF(), input.readUTF(),
                        input.readBounded(MAX_AAD_BYTES), input.readLong()))
                }
                5 -> result.writeBoolean(operations.destroyForCryptoErasure(svid, input.readUTF(), input.readUTF(), input.readUTF()))
                6 -> result.writeBoolean(operations.revoke(svid, input.readUTF(), input.readUTF(), input.readApprovals()))
                7 -> result.writeBoolean(operations.destroy(svid, input.readUTF(), input.readUTF(), input.readApprovals()))
                8 -> {
                    val keyId = input.readUTF()
                    // Fail closed: status is disclosed only to the key owner or the run manager.
                    val authorizer = preReadAuthorizer() ?: refuse(KeyBrokerRefusalReason.WRONG_OPERATION)
                    authorizer.requireStatusAuthorised(svid, keyId)
                    result.writeUTF(operations.status(keyId)?.name.orEmpty())
                }
                9 -> {
                    val key = input.readKeyRequest { requireAgreementPublicAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    val partyV = input.readBounded(MAX_PARTY_V_BYTES)
                    val count = input.readUnsignedByte()
                    if (count !in 1..2) throw IOException("invalid advertised encryption count")
                    val advertised = (0 until count).map { input.readUTF() }.toSet()
                    if (advertised.size != count) throw IOException("duplicate advertised encryption")
                    operations.agreementPublic(svid, key.keyId, key.purpose, key.domain, partyV, advertised).let {
                        result.writeUTF(it.keyVersionId)
                        result.writeBounded(it.x)
                        result.writeBounded(it.y)
                    }
                }
                10 -> {
                    val key = input.readKeyRequest { requireDecryptAgreementAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    result.writeBounded(operations.decryptAgreement(svid, key.keyId, key.purpose, key.domain, input.readBounded()))
                }
                11 -> result.writeBoolean(operations.finishAgreement(
                    svid, input.readUTF(), input.readUTF(), input.readUTF(), input.readUTF(),
                ))
                12 -> result.writeUTF(operations.rotateEnvelope(
                    svid, input.readUTF(), input.readUTF(), input.readUTF(), input.readApprovals(),
                ))
                13 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER).prepareProspective(svid,
                    RunHorizon(input.readUTF(), input.readUTF(), input.readUTF(),
                        Instant.parse(input.readUTF()), Instant.parse(input.readUTF()), Instant.parse(input.readUTF())),
                    input.readUTF()))
                14 -> {
                    val temporal = temporalFor(svid, TemporalCaller.MANAGER)
                    val version = input.readUTF()
                    val spki = input.readBounded(MAX_TEMPORAL_BYTES)
                    val roots = input.readUTF()
                    val lock = input.readUTF()
                    val genesis = GENESIS_NAMES.associateWith { input.readUTF() }
                    result.writeBoolean(temporal.bindBootstrapInputs(svid, BootstrapInputs(version, spki, roots, lock, genesis)))
                }
                15 -> result.writeAscii(temporalFor(svid, TemporalCaller.MANAGER)
                    .signBootstrap(svid, input.readBounded(MAX_TEMPORAL_BYTES)))
                16 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER)
                    .retireBootstrap(svid, input.readAscii(MAX_TEMPORAL_BYTES)))
                17 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER)
                    .acceptBootstrap(svid, input.readAscii(MAX_TEMPORAL_BYTES)))
                18 -> result.writePrepared(temporalFor(svid, TemporalCaller.MANAGER).preparedPublic(svid, input.readUTF()))
                19 -> result.writePrepared(temporalFor(svid, TemporalCaller.MANAGER).stageTrustNext(svid))
                20 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER)
                    .recordInitialProjection(svid, input.readAscii(MAX_TEMPORAL_BYTES)))
                21 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER).cutoverTrust(svid, input.readUTF()))
                22 -> {
                    val (backend, request) = input.readFinalRequest(svid, pidSnapshot = false)
                    val payload = input.readBounded(finalPayloadLimit(request.domain), minimum = 1)
                    result.writeSignature(backend.signDecodedFinalSet(svid, request.keyId, request.version, request.purpose,
                        request.domain, DecodedFinalSet.owned(listOf(payload), null)).single())
                }
                23 -> result.writeBoolean(temporalFor(svid, TemporalCaller.REFERENCE_PRODUCER)
                    .retainSignedReference(svid, input.readAscii(MAX_TEMPORAL_BYTES)))
                24 -> result.writeBoolean(temporalFor(svid, TemporalCaller.MANAGER).canRemoveVerification(svid, input.readUTF()))
                25 -> result.writeBoolean(temporalFor(svid, TemporalCaller.TIME_PRODUCER)
                    .acceptTimeAnchor(svid, input.readAscii(MAX_LINK_BYTES)))
                26 -> {
                    val temporal = temporalFor(svid, TemporalCaller.MANAGER)
                    result.writeAscii(temporal.signGenesis(svid, input.readUTF(), input.readBounded(MAX_GENESIS_BYTES)))
                }
                27 -> {
                    val temporal = temporalFor(svid, TemporalCaller.TIME_PRODUCER)
                    val count = input.readInt()
                    if (count !in 1..MAX_CHAIN_LINKS) throw IOException("invalid time chain length")
                    var remaining = MAX_CHAIN_BYTES
                    val links = List(count) {
                        val link = input.readBounded(MAX_LINK_BYTES)
                        remaining -= link.size
                        if (remaining < 0) throw IOException("time chain exceeds its total byte bound")
                        link.toString(Charsets.US_ASCII)
                    }
                    result.writeBoolean(temporal.acceptTimeChain(svid, links))
                }
                28 -> {
                    val key = input.readKeyRequest { requireMacLookupAuthorised(svid, it.keyId, it.purpose, it.domain) }
                    operations.macLookup(svid, key.keyId, key.purpose, key.domain, input.readBounded()).let { tags ->
                        if (tags.size !in 1..2 || tags.any { it.size != MAC_TAG_BYTES }) throw IOException("invalid MAC lookup result")
                        result.writeByte(tags.size)
                        tags.forEach(result::writeBounded)
                    }
                }
                29 -> {
                    val temporal = temporalFor(svid, TemporalCaller.MANAGER)
                    result.writeBounded(temporal.signRunCertificate(svid, input.readUTF(),
                        input.readBounded(MAX_TEMPORAL_BYTES), input.readBounded(MAX_TEMPORAL_BYTES)))
                }
                30, 31 -> {
                    val pidSnapshot = operation == 31
                    val (backend, request) = input.readFinalRequest(svid, pidSnapshot)
                    val count = input.readInt()
                    if (count !in 1..MAX_FINAL_STATUS_LISTS || !request.domain.endsWith("-status") && count != 1) {
                        throw IOException("invalid final set length")
                    }
                    var remaining = MAX_FINAL_SET_BYTES
                    val payloads = List(count) {
                        input.readBounded(minOf(remaining, finalPayloadLimit(request.domain)), minimum = 1).also { remaining -= it.size }
                    }
                    val snapshot = if (pidSnapshot) {
                        var templateRemaining = MAX_FINAL_HEAD_BYTES
                        FinalJwsDigestTemplate.fromDecodedFrames(List(count + 2) {
                            input.readBounded(templateRemaining).also { templateRemaining -= it.size }
                        })
                    } else null
                    val signed = backend.signDecodedFinalSet(svid, request.keyId, request.version, request.purpose, request.domain,
                        DecodedFinalSet.owned(payloads, snapshot))
                    result.writeInt(signed.size)
                    signed.forEach {
                        result.writeUTF(it.keyVersionId)
                        result.writeBounded(it.signature, 128)
                        result.writeBounded(it.publicKeySpki, 1_024)
                    }
                }
                32 -> result.writeBoolean(temporalFor(svid, TemporalCaller.PID_STATUS_PRODUCER)
                    .recordPublishedPidSnapshot(svid, input.readAscii(MAX_FINAL_HEAD_BYTES, minimum = 1)))
                else -> throw IOException("unknown broker operation")
            }
            output.writeByte(0)
            output.write(response.toByteArray())
        } catch (refusal: KeyBrokerRefusalException) {
            output.writeByte(1)
            output.writeUTF(refusal.reason.name)
        }
        output.flush()
    }

    private class KeyRequest(val keyId: String, val purpose: String, val domain: String)

    private class FinalRequest(val keyId: String, val version: String, val purpose: String, val domain: String)

    private fun preReadAuthorizer(): PreReadOperationAuthorizer? = operations as? PreReadOperationAuthorizer

    /**
     * Reads the key header and runs [authorize] before the caller reads any payload frame. A backend without
     * a pre-read authorizer authorizes inside the operation itself (after its bounded frames are read).
     */
    private inline fun DataInputStream.readKeyRequest(authorize: PreReadOperationAuthorizer.(KeyRequest) -> Unit): KeyRequest =
        KeyRequest(readUTF(), readUTF(), readUTF()).also { request -> preReadAuthorizer()?.authorize(request) }

    /** The temporal backend, once [caller] is proven: no temporal frame is read before this returns. */
    private fun temporalFor(svid: WorkloadSvid, caller: TemporalCaller): TemporalRunOperations {
        val temporal = operations as? TemporalRunOperations ?: refuse(KeyBrokerRefusalReason.WRONG_OPERATION)
        val authorizer = operations as? TemporalPreReadAuthorizer ?: refuse(KeyBrokerRefusalReason.WRONG_OPERATION)
        authorizer.requireTemporalIdentity(svid, caller)
        return temporal
    }

    /** The final-set backend and its authorized header: no final payload frame is read before this returns. */
    private fun DataInputStream.readFinalRequest(svid: WorkloadSvid, pidSnapshot: Boolean): Pair<FinalSetRpcBackend, FinalRequest> {
        val backend = operations as? FinalSetRpcBackend ?: refuse(KeyBrokerRefusalReason.WRONG_OPERATION)
        val request = FinalRequest(readUTF(), readUTF(), readUTF(), readUTF())
        backend.requireFinalSignAuthorised(svid, request.keyId, request.version, request.purpose, request.domain, pidSnapshot)
        return backend to request
    }

    override fun close() {
        if (!running.getAndSet(false)) return
        socket.close()
        val peers = synchronized(active) { active.toList() }
        peers.forEach(::closePeer)
        executor.close()
    }

    private companion object {
        const val MAX_CONNECTIONS = 16
    }
}

private const val WIRE_MAGIC = 0x42474b31
private const val MAX_BYTES = 16 * 1024 * 1024
private const val MAX_CIPHERTEXT_BYTES = MAX_BYTES + 16 // AES-GCM 16-byte authentication tag
private const val MAX_NONCE_BYTES = 64
private const val MAX_WRAPPED_DEK_BYTES = 1024
private const val MAX_PARTY_V_BYTES = 1024
private const val MAX_AAD_BYTES = 65_536
private const val MAC_TAG_BYTES = 32       // HMAC-SHA-256
private const val MAX_LINK_BYTES = 16_384    // the anchor verifier's own limit (a real anchor is under 1 KiB)
private const val MAX_GENESIS_BYTES = 262_144
private const val MAX_TEMPORAL_BYTES = 1 shl 20  // every other manager/producer frame (bootstrap payload <= 1 MB)
// One complete restart chain (30-day run at the 15-minute heartbeat, genesis and final head), bounded in links and
// total bytes; the same two numbers as TemporalRunState (this file must compile alone in the client closure).
private const val MAX_CHAIN_LINKS = 2_882
private const val MAX_CHAIN_BYTES = 4 shl 20
/** Upper bound on one complete broker RPC exchange, on both the client and the server side. */
internal const val RPC_REQUEST_DEADLINE_MILLIS: Long = 30_000

/** Shared daemon timer that closes a socket whose exchange outlives [RPC_REQUEST_DEADLINE_MILLIS]. */
private val RPC_DEADLINE_TIMER: ScheduledExecutorService = java.util.concurrent.ScheduledThreadPoolExecutor(1) { task ->
    Thread(task, "bgow-broker-rpc-deadline").apply { isDaemon = true }
}.apply { removeOnCancelPolicy = true }

private fun refuse(reason: KeyBrokerRefusalReason): Nothing = throw KeyBrokerRefusalException(reason)

private val GENESIS_NAMES = listOf("PROJECTION_RP_REGISTRY", "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR")

private fun DataOutputStream.writeBounded(value: ByteArray, limit: Int = MAX_BYTES) {
    require(value.size <= limit)
    writeInt(value.size)
    write(value)
}

private fun DataInputStream.readBounded(limit: Int = MAX_BYTES, minimum: Int = 0): ByteArray {
    val length = readInt()
    if (length !in minimum..limit) throw IOException("broker frame exceeds limit")
    return ByteArray(length).also { readFully(it) }
}

private fun DataOutputStream.writeAscii(value: String, limit: Int = MAX_BYTES) =
    writeBounded(value.toByteArray(Charsets.US_ASCII), limit)

private fun DataInputStream.readAscii(limit: Int = MAX_BYTES, minimum: Int = 0): String =
    readBounded(limit, minimum).toString(Charsets.US_ASCII)

private fun DataOutputStream.writeKeyRequest(keyId: String, purpose: String, domain: String) {
    writeUTF(keyId); writeUTF(purpose); writeUTF(domain)
}

private fun DataOutputStream.writeSignature(value: OpaqueSignature) {
    writeUTF(value.keyVersionId); writeBounded(value.signature); writeBounded(value.publicKeySpki)
}

private fun DataInputStream.readSignature() = OpaqueSignature(readUTF(), readBounded(), readBounded())

private fun DataOutputStream.writePrepared(value: PreparedSignerPublic) {
    writeUTF(value.keyVersionId); writeBounded(value.spki)
}

private fun DataInputStream.readPrepared() = PreparedSignerPublic(readUTF(), readBounded())

private fun DataOutputStream.writeWrapped(value: OpaqueWrappedObject) {
    writeUTF(value.logicalKeyId); writeUTF(value.keyVersionId)
    writeBounded(value.objectNonce, MAX_NONCE_BYTES); writeBounded(value.ciphertext, MAX_CIPHERTEXT_BYTES)
    writeBounded(value.wrappingNonce, MAX_NONCE_BYTES); writeBounded(value.wrappedDek, MAX_WRAPPED_DEK_BYTES)
}

private fun DataInputStream.readWrapped() = readWrappedBody(readUTF(), readUTF())

private fun DataInputStream.readWrappedBody(logicalKeyId: String, keyVersionId: String) = OpaqueWrappedObject(
    logicalKeyId, keyVersionId,
    readBounded(MAX_NONCE_BYTES), readBounded(MAX_CIPHERTEXT_BYTES),
    readBounded(MAX_NONCE_BYTES), readBounded(MAX_WRAPPED_DEK_BYTES),
)

private fun DataOutputStream.writeApprovals(approvals: Set<Approval>) {
    require(approvals.size <= 8)
    writeByte(approvals.size)
    approvals.forEach {
        writeUTF(it.role)
        writeUTF(it.subject)
        writeUTF(it.proof)
        writeUTF(it.jti)
        writeLong(it.expiresAtEpochSecond)
    }
}

private fun DataInputStream.readApprovals(): Set<Approval> {
    val count = readUnsignedByte()
    if (count > 8) throw IOException("too many approvals")
    return (0 until count).map {
        Approval(readUTF(), readUTF(), readUTF(), readUTF(), readLong())
    }.toSet()
}

private fun X509Certificate.hasOnlySpiffeId(expected: String): Boolean =
    subjectAlternativeNames.orEmpty().filter { it.size >= 2 && it[0] == 6 }.map { it[1] } == listOf(expected)
