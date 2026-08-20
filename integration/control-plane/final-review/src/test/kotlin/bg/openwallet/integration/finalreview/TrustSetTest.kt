package bg.openwallet.integration.finalreview

import java.time.Duration
import java.util.Base64

/**
 * Criterion #1, trust-set half: exactly three scope-specific pairwise-distinct
 * caller-pinned out-of-run Ed25519 identities and keys.
 */
internal fun testTrustSetContract() {
    val register = Fixture.runKeyRegister()
    val bytes = Jcs.bytes(Fixture.trustSetObject())
    val accepted = FinalReviewerTrustSet.accept(
        bytes,
        Fixture.trustSetSchema(),
        sha256Hex(bytes),
        Fixture.horizon(),
        register,
    )
    checkThat(accepted.rows.size == Canon.scopeEnum.size, "the accepted set has ${accepted.rows.size} rows")
    checkThat(
        accepted.rows.map { it.scope.name } == Canon.scopeEnum,
        "the accepted rows are ${accepted.rows.map { it.scope.name }}",
    )
    checkThat(
        accepted.rows.map { it.keyId }.toSet().size == accepted.rows.size &&
            accepted.rows.map { it.reviewerId }.toSet().size == accepted.rows.size &&
            accepted.rows.map { it.publicKey.spkiSha256 }.toSet().size == accepted.rows.size,
        "the accepted rows are not pairwise distinct",
    )
    // The expected key material is the externally generated SubjectPublicKeyInfo,
    // not a copy the module retained: `ReviewerPublicKey` consumes the octets and
    // stores no array, so there is nothing here that a later mutation could
    // desynchronise from the key id.
    accepted.rows.forEach { row ->
        val holder = Fixture.keyholders.single { it.scope == row.scope }
        checkThat(
            row.keyId == sha256Hex(holder.spki),
            "the ${row.scope} key id is not SHA-256 of its own SubjectPublicKeyInfo",
        )
        checkThat(
            row.publicKey.spkiSha256 == sha256Hex(holder.spki),
            "the ${row.scope} row resolved another key",
        )
        checkThat(
            holder.spki.size.toLong() == Canon.spkiOctets,
            "the ${row.scope} SubjectPublicKeyInfo is ${holder.spki.size} octets",
        )
    }

    // Every member the profile declares is present, and the schema closes the set.
    val root = StrictJson.parse(bytes) as JsonObject
    checkThat(
        root.members.keys.toList().sorted() == Canon.trustSetExactFields.sorted(),
        "the accepted set carries ${root.members.keys}, canon fixes ${Canon.trustSetExactFields}",
    )
    checkThat(
        root.row(0).members.keys.toList().sorted() == Canon.reviewerRowExactFields.sorted(),
        "a row carries ${root.row(0).members.keys}, canon fixes ${Canon.reviewerRowExactFields}",
    )

    // Unpadded base64url has the same unique-representation requirement as
    // padded DSSE base64: unused trailing bits must be zero. Mutate only those
    // bits in a conforming SPKI spelling, preserving the decoded key octets.
    val encodedSpki = (root.row(0).members.getValue("public_key_spki_der_b64") as JsonString).value
    val urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    val canonicalIndex = urlAlphabet.indexOf(encodedSpki.last())
    checkThat(
        encodedSpki.length % 4 == 3 && canonicalIndex >= 0 && canonicalIndex % 4 == 0,
        "the SPKI control does not end in two zero unused bits",
    )
    val nonCanonicalSpki = encodedSpki.dropLast(1) + urlAlphabet[canonicalIndex + 1]
    checkThat(
        Base64.getUrlDecoder().decode(nonCanonicalSpki)
            .contentEquals(Base64.getUrlDecoder().decode(encodedSpki)),
        "the base64url trailing-bit probe changed the decoded SPKI octets",
    )
    val nonCanonicalSpkiRoot = root.withRow(
        0,
        root.row(0).with("public_key_spki_der_b64", JsonString(nonCanonicalSpki)),
    )
    val nonCanonicalSpkiBytes = Jcs.bytes(nonCanonicalSpkiRoot)
    expectRejection(
        FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
        "SPKI with non-zero unused base64url bits",
    ) {
        FinalReviewerTrustSet.accept(
            nonCanonicalSpkiBytes,
            Fixture.trustSetSchema(),
            sha256Hex(nonCanonicalSpkiBytes),
            Fixture.horizon(),
            register,
        )
    }

    // Out-of-order rows are refused even though every row is individually valid.
    val reversed = root.with(
        "reviewers",
        JsonArray((root.members.getValue("reviewers") as JsonArray).values.reversed()),
    )
    val reversedBytes = Jcs.bytes(reversed)
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ORDER, "descending scope order") {
        FinalReviewerTrustSet.accept(
            reversedBytes,
            Fixture.trustSetSchema(),
            sha256Hex(reversedBytes),
            Fixture.horizon(),
            register,
        )
    }

    // A shared key across two scopes is refused.
    val shared = root.withRow(1, root.row(1).with("public_key_spki_der_b64", root.row(0).members.getValue("public_key_spki_der_b64")))
        .let { it.withRow(1, it.row(1).with("key_id", root.row(0).members.getValue("key_id"))) }
    val sharedBytes = Jcs.bytes(shared)
    expectRejection(FinalReviewRejectionReason.NOT_PAIRWISE_DISTINCT, "shared reviewer key") {
        FinalReviewerTrustSet.accept(
            sharedBytes,
            Fixture.trustSetSchema(),
            sha256Hex(sharedBytes),
            Fixture.horizon(),
            register,
        )
    }

    // A key id that is not the digest of its own key is refused.
    val wrongKeyId = root.withRow(0, root.row(0).with("key_id", JsonString(sha256Hex("not-this-key".toByteArray()))))
    val wrongKeyIdBytes = Jcs.bytes(wrongKeyId)
    expectRejection(FinalReviewRejectionReason.KEY_ID_IS_NOT_THE_SPKI_DIGEST, "key id drift") {
        FinalReviewerTrustSet.accept(
            wrongKeyIdBytes,
            Fixture.trustSetSchema(),
            sha256Hex(wrongKeyIdBytes),
            Fixture.horizon(),
            register,
        )
    }

    // Row validity is bound to the reserved horizon on both ends.
    val late = Jcs.bytes(Fixture.trustSetObject(validFrom = Fixture.runStart.plusSeconds(1)))
    expectRejection(FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL, "valid_from after run_start") {
        FinalReviewerTrustSet.accept(late, Fixture.trustSetSchema(), sha256Hex(late), Fixture.horizon(), register)
    }
    val short = Jcs.bytes(
        Fixture.trustSetObject(validUntil = Fixture.teardown.plus(Duration.ofHours(Canon.validUntilMarginHours))),
    )
    expectRejection(FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL, "valid_until exactly at the margin") {
        FinalReviewerTrustSet.accept(short, Fixture.trustSetSchema(), sha256Hex(short), Fixture.horizon(), register)
    }
    val far = Jcs.bytes(
        Fixture.trustSetObject(
            validUntil = Fixture.runStart.plus(Duration.ofDays(Canon.validUntilMaximumDays)).plusSeconds(1),
        ),
    )
    expectRejection(FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL, "valid_until beyond the ceiling") {
        FinalReviewerTrustSet.accept(far, Fixture.trustSetSchema(), sha256Hex(far), Fixture.horizon(), register)
    }

    // The profile's own maximum-bytes annotation is enforced before parsing,
    // so an oversize artefact cannot force an unbounded parse.
    val oversize = ("[\"" + "A".repeat(Canon.trustSetMaximumBytes.toInt()) + "\"]").toByteArray()
    checkThat(
        oversize.size > Canon.trustSetMaximumBytes,
        "the oversize fixture is ${oversize.size} octets, not above ${Canon.trustSetMaximumBytes}",
    )
    expectRejection(FinalReviewRejectionReason.OVERSIZE_ARTEFACT, "an artefact above the profile cap") {
        FinalReviewerTrustSet.accept(
            oversize,
            Fixture.trustSetSchema(),
            sha256Hex(oversize),
            Fixture.horizon(),
            register,
        )
    }

    // A different run's set does not authenticate this run.
    val otherRun = Jcs.bytes(Fixture.trustSetObject(run = b64u(ByteArray(16) { 9 })))
    expectRejection(FinalReviewRejectionReason.WRONG_RUN, "another run's trust set") {
        FinalReviewerTrustSet.accept(
            otherRun,
            Fixture.trustSetSchema(),
            sha256Hex(otherRun),
            Fixture.horizon(),
            register,
        )
    }

    println(
        "PROOF trust set rows=${accepted.rows.size} scopes=${accepted.rows.map { it.scope.name }} " +
            "distinct_keys=${accepted.rows.map { it.keyId }.toSet().size} " +
            "spki_octets=${Fixture.keyholders.map { it.spki.size }.toSet()} " +
            "digest=${accepted.sha256.take(16)} run=${accepted.runId}",
    )
}

/**
 * Criterion #1: the caller's out-of-band digest is the only trust anchor.
 *
 * Canon is explicit that neither the file, the context, the request, the
 * archive nor the verdict may self-assert it, so the pin is a required
 * parameter with no default and a wrong pin refuses even when every other rule
 * holds.
 */
internal fun testTrustSetCallerPin() {
    val register = Fixture.runKeyRegister()
    val bytes = Jcs.bytes(Fixture.trustSetObject())
    val wrongPin = sha256Hex("some other trust set".toByteArray())
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "wrong caller pin") {
        FinalReviewerTrustSet.accept(bytes, Fixture.trustSetSchema(), wrongPin, Fixture.horizon(), register)
    }
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISSING, "absent caller pin") {
        FinalReviewerTrustSet.accept(bytes, Fixture.trustSetSchema(), "", Fixture.horizon(), register)
    }

    // One flipped octet anywhere in the file changes the digest, so a mutated
    // set can never satisfy a pin the caller took before the mutation.
    val pin = sha256Hex(bytes)
    val mutated = bytes.clone()
    mutated[mutated.size / 2] = if (mutated[mutated.size / 2] == 'a'.code.toByte()) 'b'.code.toByte() else 'a'.code.toByte()
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "one mutated octet") {
        FinalReviewerTrustSet.accept(mutated, Fixture.trustSetSchema(), pin, Fixture.horizon(), register)
    }

    // The verifier must be handed the schema it names.
    expectRejection(FinalReviewRejectionReason.WRONG_SCHEMA_SUPPLIED, "another artefact's schema") {
        FinalReviewerTrustSet.accept(bytes, Fixture.verdictSchema(), pin, Fixture.horizon(), register)
    }
    println("PROOF caller pin anchor=${pin.take(16)} refusals=${refusals()}")
}

/**
 * Criterion #1 and #3: no runtime, no run scope, no `OPS-KEYS` and no
 * `evidence-dsse-signer` key.
 *
 * The hazard removed by construction is the key *source*: the only key any
 * verifier here ever uses comes from the caller-pinned trust set, and the
 * module has no broker, no catalogue read and no network. What remains
 * detectable — a run key smuggled *into* the trust set — is guarded by a
 * register that must cover every catalogue key before it is usable.
 */
internal fun testNoRunOrOpsKeysKey() {
    val holders = Fixture.keyholders
    val evidenceSigner = "evidence-dsse-signer"

    // A register that omits catalogue keys is refused, so an empty or partial
    // exclusion cannot buy admission.
    val catalogue = Fixture.catalogueBytes()
    expectRejection(FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER, "empty register") {
        RunKeyRegister.of(catalogue, sha256Hex(catalogue), emptyMap())
    }
    val complete = Fixture.runKeyRegister()
    checkThat(
        evidenceSigner in complete.coveredKeyIds,
        "the register does not cover $evidenceSigner; it covers ${complete.coveredKeyIds.size} keys",
    )
    checkThat(
        complete.coveredKeyIds.size >= 40,
        "the register covers only ${complete.coveredKeyIds.size} catalogue keys",
    )

    // The catalogue itself is caller-pinned, so a substituted catalogue refuses.
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "substituted catalogue") {
        RunKeyRegister.of(catalogue, sha256Hex("a different catalogue".toByteArray()), emptyMap())
    }

    // A catalogue that declares `key_catalog` twice is refused rather than
    // resolved. This is the one input where a duplicate member is not already
    // caught by re-canonicalisation, because the catalogue is parsed and never
    // compared with its own canonical form. Without the reader's duplicate rule
    // the octets below would be read last-wins: the empty first occurrence would
    // be discarded, the register would cover the real catalogue, and this
    // ambiguous file would be accepted as the exhaustive run-key enumeration.
    // Which occurrence a parser honours is that parser's choice, and a
    // key-provenance table cannot rest on one.
    val catalogueText = catalogue.toString(Charsets.UTF_8)
    checkThat(
        catalogueText.startsWith("{\"key_catalog\":["),
        "the catalogue no longer begins with its key_catalog member",
    )
    val ambiguous = catalogueText
        .replaceFirst("{\"key_catalog\":[", "{\"key_catalog\":[],\"key_catalog\":[")
        .toByteArray(Charsets.UTF_8)
    val fullRows = Fixture.registerRows()
    expectRejection(FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER, "catalogue with a duplicated member") {
        RunKeyRegister.of(ambiguous, sha256Hex(ambiguous), fullRows)
    }
    // The control: the same register against the unambiguous catalogue is
    // accepted, so the refusal above is the duplicate member and nothing else.
    checkThat(
        RunKeyRegister.of(catalogue, sha256Hex(catalogue), fullRows).coveredKeyIds == complete.coveredKeyIds,
        "the unambiguous catalogue with the same register does not produce the same coverage",
    )

    // Now smuggle the PRIVACY reviewer's key in as the evidence DSSE signer and
    // require the refusal to name it.
    val poisoned = Fixture.runKeyRegister(mapOf(evidenceSigner to sha256Hex(holders[0].spki)))
    val bytes = Jcs.bytes(Fixture.trustSetObject())
    val namedRefusal = captureRejection {
        FinalReviewerTrustSet.accept(bytes, Fixture.trustSetSchema(), sha256Hex(bytes), Fixture.horizon(), poisoned)
    }
    val named = namedRefusal?.let { "${it.reason}:${it.detail}" }.orEmpty()
    checkThat(
        named.startsWith("${FinalReviewRejectionReason.FORBIDDEN_KEY_PROVENANCE}") && named.contains(evidenceSigner),
        "a reviewer row carrying the $evidenceSigner key was not refused by name: '$named'",
    )

    // The same for a run signer in another scope's row.
    // Sorted, not "the first one the set happens to yield": a frozen set has no
    // defined iteration order, so an unsorted pick would name a different key
    // on every run and this proof line would record nothing repeatable.
    val runSigner = complete.coveredKeyIds.sorted().first { it.endsWith("-signer") && it != evidenceSigner }
    val poisonedRun = Fixture.runKeyRegister(mapOf(runSigner to sha256Hex(holders[2].spki)))
    expectRejection(FinalReviewRejectionReason.FORBIDDEN_KEY_PROVENANCE, "run signer as TECHNICAL reviewer") {
        FinalReviewerTrustSet.accept(
            bytes,
            Fixture.trustSetSchema(),
            sha256Hex(bytes),
            Fixture.horizon(),
            poisonedRun,
        )
    }
    println(
        "PROOF run key register catalogue=${complete.catalogueSha256.take(16)} " +
            "covered=${complete.coveredKeyIds.size} refused=[$evidenceSigner,$runSigner]",
    )
}

/**
 * Criterion #3: importing a reviewer private key has no representable form.
 *
 * Every entry point that takes key material is checked, not only the main one:
 * the trust-set row, the raw [ReviewerPublicKey] factory and the challenge
 * proof's own `key_id` all resolve through the same 44-octet RFC 8410
 * SubjectPublicKeyInfo, and a 48-octet PKCS#8 private key fits none of them.
 */
internal fun testPrivateKeyImportIsUnrepresentable() {
    val holder = Fixture.keyholders[0]
    checkThat(
        holder.pkcs8.size != ReviewerPublicKey.SPKI_OCTETS,
        "the fixture private key is ${holder.pkcs8.size} octets, the same size as a public key",
    )

    // Entry point 1: the raw public-key factory.
    expectRejection(FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY, "PKCS#8 into the key factory") {
        ReviewerPublicKey.of(holder.pkcs8)
    }
    // A 44-octet blob that is not the RFC 8410 encoding is refused too, so the
    // length alone is not what is being trusted.
    expectRejection(FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY, "wrong 44-octet prefix") {
        ReviewerPublicKey.of(ByteArray(ReviewerPublicKey.SPKI_OCTETS) { 0x41 })
    }

    // Entry point 2: a trust-set row.
    val root = StrictJson.parse(Jcs.bytes(Fixture.trustSetObject())) as JsonObject
    val privateRow = root.withRow(
        0,
        root.row(0).with("public_key_spki_der_b64", JsonString(b64u(holder.pkcs8))),
    )
    val privateBytes = Jcs.bytes(privateRow)
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "PKCS#8 in a trust-set row") {
        FinalReviewerTrustSet.accept(
            privateBytes,
            Fixture.trustSetSchema(),
            sha256Hex(privateBytes),
            Fixture.horizon(),
            Fixture.runKeyRegister(),
        )
    }

    // Entry point 3: standard base64 with padding, which would smuggle a longer
    // blob past a length check that counted characters instead of octets.
    val padded = Base64.getUrlEncoder().encodeToString(holder.spki)
    checkThat(padded.endsWith("="), "the fixture encoding has no padding to smuggle")
    val paddedRow = root.withRow(0, root.row(0).with("public_key_spki_der_b64", JsonString(padded)))
    val paddedBytes = Jcs.bytes(paddedRow)
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "padded base64 key") {
        FinalReviewerTrustSet.accept(
            paddedBytes,
            Fixture.trustSetSchema(),
            sha256Hex(paddedBytes),
            Fixture.horizon(),
            Fixture.runKeyRegister(),
        )
    }
    println(
        "PROOF private key import spki_octets=${holder.spki.size} pkcs8_octets=${holder.pkcs8.size} " +
            "refusals=${refusals()}",
    )
}
