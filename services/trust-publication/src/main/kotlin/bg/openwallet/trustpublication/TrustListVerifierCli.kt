package bg.openwallet.trustpublication

import java.io.ByteArrayInputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import kotlin.system.exitProcess

/**
 * B-H2: command-line verifier for the EU trust chain (EU LOTL → pivots → member-state TSL) and, optionally,
 * which granted trust service of the member-state TSL issued a given certificate.
 *
 * ```
 * TrustListVerifierCli --oj-certs oj.pem [--oj-url URL] [--lotl FILE|URL] [--territory BG]
 *                      [--tsl FILE] [--pivot-dir DIR] [--now ISO-8601] [--check-cert FILE]...
 * ```
 * `--insecure-tofu` replaces `--oj-certs` with the unverified LOTL's own EU self-pointer certificates; it is a
 * diagnostic for smoke tests only and is reported as such.
 *
 * Exit codes: 0 verified, 2 verification failed, 64 usage error.
 */
object TrustListVerifierCli {
    data class Options(
        val ojUrl: String = EuTrustChainResolver.OJ_2026_1944_URL,
        val ojCertsFile: Path? = null,
        val insecureTofu: Boolean = false,
        val lotl: String = PUBLIC_EU_LOTL_URL,
        val territory: String = "BG",
        val tslFile: Path? = null,
        val pivotDir: Path? = null,
        val now: Instant? = null,
        val checkCerts: List<Path> = emptyList(),
    )

    fun parseArgs(args: Array<String>): Options {
        var options = Options()
        var index = 0
        fun value(): String {
            require(index + 1 < args.size) { "missing value for ${args[index]}" }
            index++
            return args[index]
        }
        while (index < args.size) {
            when (val arg = args[index]) {
                "--oj-url" -> options = options.copy(ojUrl = value())
                "--oj-certs" -> options = options.copy(ojCertsFile = Path.of(value()))
                "--insecure-tofu" -> options = options.copy(insecureTofu = true)
                "--lotl" -> options = options.copy(lotl = value())
                "--territory" -> {
                    val rawTerritory = value()
                    val territory = rawTerritory.uppercase()
                    require(rawTerritory.length == 2 && rawTerritory.all { it in 'A'..'Z' || it in 'a'..'z' } && territory != "EU") {
                        "--territory must be a two-letter member-state code other than EU"
                    }
                    options = options.copy(territory = territory)
                }
                "--tsl" -> options = options.copy(tslFile = Path.of(value()))
                "--pivot-dir" -> options = options.copy(pivotDir = Path.of(value()))
                "--now" -> options = options.copy(now = Instant.parse(value()))
                // `List<Path> + Path` would append each name element (Path is Iterable<Path>).
                "--check-cert" -> options = options.copy(checkCerts = options.checkCerts + listOf(Path.of(value())))
                else -> throw IllegalArgumentException("unknown argument $arg")
            }
            index++
        }
        require(options.ojCertsFile != null || options.insecureTofu) { "--oj-certs is required" }
        return options
    }

    const val EXIT_VERIFIED: Int = 0
    const val EXIT_VERIFICATION_FAILED: Int = 2
    const val EXIT_USAGE: Int = 64

    /** Usage / input-file problems (unreadable or malformed `--oj-certs`): exit [EXIT_USAGE]. */
    private class UsageFailure(message: String, cause: Throwable?) : RuntimeException(message, cause)

    /**
     * Runs the verification and returns the process exit code; output lines go to [out]. Never throws for
     * fetch, I/O, parse or verification problems (L4): those are reported and mapped to the documented codes.
     */
    fun run(options: Options, out: (String) -> Unit, networkFetch: (URI) -> ByteArray = EuTrustChainResolver.httpsFetcher()): Int = try {
        verify(options, out, networkFetch)
    } catch (failure: UsageFailure) {
        out("USAGE: ${failure.message}")
        EXIT_USAGE
    } catch (failure: EuTrustChainException) {
        out("FAILED: ${failure.message}")
        EXIT_VERIFICATION_FAILED
    } catch (failure: XmlTslVerificationException) {
        out("FAILED: ${failure.reason}")
        EXIT_VERIFICATION_FAILED
    } catch (failure: Exception) {
        out("FAILED: ${failure.javaClass.simpleName}")
        EXIT_VERIFICATION_FAILED
    }

    /** Parses [args] and runs; returns the exit code (64 for any usage error, never an uncaught exception). */
    fun execute(
        args: Array<String>,
        out: (String) -> Unit,
        err: (String) -> Unit,
        networkFetch: (URI) -> ByteArray = EuTrustChainResolver.httpsFetcher(),
    ): Int {
        val options = try {
            parseArgs(args)
        } catch (failure: RuntimeException) {
            // IllegalArgumentException (incl. InvalidPathException) and DateTimeParseException from --now.
            err("usage error: ${failure.message}")
            return EXIT_USAGE
        }
        return run(options, out, networkFetch)
    }

    private fun verify(options: Options, out: (String) -> Unit, networkFetch: (URI) -> ByteArray): Int {
        val now = options.now ?: Instant.now()
        val ojCertificates = if (options.insecureTofu) {
            null
        } else {
            try {
                EuTrustChainResolver.parsePemCertificates(Files.readString(requireNotNull(options.ojCertsFile)))
            } catch (failure: Exception) {
                throw UsageFailure("--oj-certs is unreadable or not a strict-DER PEM bundle (${failure.javaClass.simpleName})", failure)
            }
        }
        val lotlBytes = try {
            if (options.lotl.startsWith("https://")) networkFetch(URI(options.lotl)) else Files.readAllBytes(Path.of(options.lotl))
        } catch (failure: Exception) {
            throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "failed to read the EU LOTL (${failure.javaClass.simpleName})", failure)
        }
        val trustedLotlKeys = ojCertificates ?: run {
            out("WARNING: --insecure-tofu: LOTL keys taken from the unverified LOTL itself (diagnostic only, not a trust decision)")
            try {
                EtsiTs119612XmlLotl.parseXmlTslUnverified(lotlBytes).schemeInformation.euLotlPivotPointers().flatMap { it.certificates() }
            } catch (failure: Exception) {
                throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "LOTL is not a well-formed ETSI TS 119 612 list", failure)
            }
        }
        if (trustedLotlKeys.isEmpty()) {
            throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "no LOTL signing certificates are available")
        }
        val fetch: (URI) -> ByteArray = { uri ->
            val local = options.pivotDir?.resolve(uri.path.substringAfterLast('/'))?.takeIf { Files.isRegularFile(it) }
            when {
                local != null -> Files.readAllBytes(local)
                options.tslFile != null && !EuTrustChainResolver.DEFAULT_PIVOT_PATTERN.matches(uri.toString()) -> Files.readAllBytes(options.tslFile)
                else -> networkFetch(uri)
            }
        }
        val chain = EuTrustChainResolver.resolveEuTrustChain(lotlBytes, options.ojUrl, trustedLotlKeys, fetch, now, options.territory)
        val lotlInfo = chain.euLotl.lotl.document.schemeInformation
        out("EU LOTL: sequence=${lotlInfo.tslSequenceNumber} nextUpdate=${lotlInfo.nextUpdate} signer=${chain.euLotl.lotl.signerCertificate.subjectX500Principal.name}")
        chain.euLotl.pivots.forEach { out("  pivot: ${it.location} sequence=${it.sequenceNumber}") }
        val tslInfo = chain.memberStateTsl.document.schemeInformation
        out(
            "${chain.territory} TSL: ${chain.memberStatePointer.tslLocation} sequence=${tslInfo.tslSequenceNumber} " +
                "nextUpdate=${tslInfo.nextUpdate} signer=${chain.memberStateTsl.signerCertificate.subjectX500Principal.name}",
        )
        out("  providers=${chain.memberStateTsl.document.trustServiceProviders.size} services=${chain.memberStateTsl.document.trustServiceProviders.sumOf { it.services.size }}")
        var allIssued = true
        for (path in options.checkCerts) {
            val cert = try {
                readCertificate(path)
            } catch (failure: Exception) {
                allIssued = false
                out("CERT $path: unreadable (${failure.javaClass.simpleName})")
                continue
            }
            val issuers = findIssuingServices(chain.memberStateTsl.document, cert)
            if (issuers.isEmpty()) {
                allIssued = false
                out("CERT ${cert.subjectX500Principal.name}: no issuing service in the ${chain.territory} TSL")
            }
            for ((tsp, service) in issuers) {
                out(
                    "CERT ${cert.subjectX500Principal.name}: issued by '${service.primaryName()}' (${tsp.primaryName()}) " +
                        "type=${service.serviceTypeIdentifier} statusAtIssuance=${service.statusAt(cert.notBefore.toInstant())} " +
                        "statusNow=${service.statusAt(now)}",
                )
            }
        }
        return if (allIssued) EXIT_VERIFIED else EXIT_VERIFICATION_FAILED
    }

    /** Services whose certificate subject is [cert]'s issuer and whose key verifies [cert]'s signature. */
    fun findIssuingServices(document: XmlTslDocument, cert: X509Certificate): List<Pair<XmlTrustServiceProvider, XmlTspService>> =
        document.trustServiceProviders.flatMap { tsp ->
            tsp.services.filter { service ->
                service.certificates().any { serviceCert ->
                    serviceCert.subjectX500Principal == cert.issuerX500Principal &&
                        runCatching { cert.verify(serviceCert.publicKey) }.isSuccess
                }
            }.map { tsp to it }
        }

    private fun readCertificate(path: Path): X509Certificate {
        val bytes = Files.readAllBytes(path)
        val text = String(bytes, Charsets.US_ASCII)
        if (text.contains("-----BEGIN CERTIFICATE-----")) return EuTrustChainResolver.parsePemCertificates(text).first()
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
    }

    @JvmStatic
    fun main(args: Array<String>) {
        exitProcess(execute(args, ::println, System.err::println))
    }
}
