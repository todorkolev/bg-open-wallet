package bg.openwallet.statusservice

import org.flywaydb.core.Flyway
import org.tukaani.xz.XZInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.sql.DriverManager
import java.util.Comparator
import java.util.concurrent.TimeUnit

internal class EmbeddedPostgres private constructor(
    private val root: Path,
    private val data: Path,
    val port: Int,
) : AutoCloseable {
    val user = "status_service"
    val password = "production-composition"
    val database = "status_service"
    val jdbcUrl = "jdbc:postgresql://127.0.0.1:$port/$database"
    val r2dbcUrl = "r2dbc:postgresql://$user:$password@127.0.0.1:$port/$database"

    fun migrate() {
        val result = Flyway.configure().dataSource(jdbcUrl, user, password).locations("classpath:db/migration").load().migrate()
        check(result.success && result.migrationsExecuted == 10 && result.targetSchemaVersion == "10")
    }

    fun environment(): Map<String, String> = mapOf(
        "BGOW_STATUS_R2DBC_URL" to r2dbcUrl,
        "BGOW_STATUS_JDBC_URL" to jdbcUrl,
        "BGOW_STATUS_DATABASE_USER" to user,
        "BGOW_STATUS_DATABASE_PASSWORD" to password,
    )

    fun restart() {
        val control = root.resolve("postgres/bin/pg_ctl")
        runCommand(control, "-D", data.toString(), "-w", "stop")
        val started = runCommand(
            control, "-D", data.toString(), "-l", root.resolve("postgres.log").toString(),
            "-o", "-h 127.0.0.1 -k $root -p $port", "-w", "start",
        )
        check("server started" in started)
    }

    override fun close() {
        runCommand(root.resolve("postgres/bin/pg_ctl"), "-D", data.toString(), "-w", "stop")
        deleteTree(root)
    }

    companion object {
        private const val ARCHIVE_RESOURCE = "postgres-linux-x86_64.txz"

        fun <T> withStarted(scratch: Path, block: (EmbeddedPostgres) -> T): T {
            deleteTree(scratch)
            Files.createDirectories(scratch)
            val distribution = scratch.resolve("postgres")
            Files.createDirectories(distribution)
            requireNotNull(EmbeddedPostgres::class.java.classLoader.getResourceAsStream(ARCHIVE_RESOURCE)) {
                "pinned PostgreSQL archive is absent from the database test runtime"
            }.use { compressed -> XZInputStream(compressed).use { extractTar(it, distribution) } }
            val bin = distribution.resolve("bin")
            val version = runCommand(bin.resolve("postgres"), "--version")
            check(version == "postgres (PostgreSQL) 18.4") { "unexpected embedded database: $version" }
            val data = scratch.resolve("data")
            runCommand(bin.resolve("initdb"), "-D", data.toString(), "-U", "status_service", "--auth=trust", "-E", "UTF8", "--locale=C")
            val port = ServerSocket(0).use { it.localPort }
            val started = runCommand(
                bin.resolve("pg_ctl"), "-D", data.toString(), "-l", scratch.resolve("postgres.log").toString(),
                "-o", "-h 127.0.0.1 -k $scratch -p $port", "-w", "start",
            )
            check("server started" in started)
            val postgres = EmbeddedPostgres(scratch, data, port)
            DriverManager.getConnection("jdbc:postgresql://127.0.0.1:$port/postgres", postgres.user, postgres.password).use { connection ->
                connection.createStatement().use { it.executeUpdate("CREATE DATABASE ${postgres.database}") }
            }
            println("PROOF embedded-postgres extraction=in-jvm-xz version=$version initdb=success startup=server-started loopback_port=$port")
            return try { block(postgres) } finally { postgres.close() }
        }

        private fun extractTar(input: InputStream, root: Path) {
            val header = ByteArray(512)
            while (true) {
                readExactly(input, header, header.size)
                if (header.all { it == 0.toByte() }) break
                val prefix = text(header, 345, 155)
                val name = listOf(prefix, text(header, 0, 100)).filter(String::isNotEmpty).joinToString("/")
                val mode = octal(header, 100, 8)
                val size = octal(header, 124, 12)
                val target = root.resolve(name).normalize()
                check(target != root && target.startsWith(root)) { "unsafe PostgreSQL archive path: $name" }
                when (header[156].toInt().toChar()) {
                    '\u0000', '0' -> {
                        Files.createDirectories(target.parent)
                        Files.newOutputStream(target, StandardOpenOption.CREATE_NEW).use { copyExactly(input, it, size) }
                        if (mode and 0b001001001 != 0L) Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rwxr-xr-x"))
                    }
                    '5' -> { Files.createDirectories(target); copyExactly(input, null, size) }
                    '2' -> {
                        val link = Path.of(text(header, 157, 100))
                        val resolved = target.parent.resolve(link).normalize()
                        check(!link.isAbsolute && resolved.startsWith(root)) { "unsafe PostgreSQL archive link: $name -> $link" }
                        Files.createDirectories(target.parent)
                        Files.createSymbolicLink(target, link)
                        copyExactly(input, null, size)
                    }
                    else -> error("unsupported PostgreSQL archive entry type ${header[156].toInt().toChar()} for $name")
                }
                copyExactly(input, null, (512 - size % 512) % 512)
            }
        }

        private fun text(bytes: ByteArray, offset: Int, length: Int): String {
            val end = (offset until offset + length).firstOrNull { bytes[it] == 0.toByte() } ?: offset + length
            return String(bytes, offset, end - offset, StandardCharsets.US_ASCII).trim()
        }

        private fun octal(bytes: ByteArray, offset: Int, length: Int): Long = text(bytes, offset, length).ifEmpty { "0" }.toLong(8)

        private fun readExactly(input: InputStream, bytes: ByteArray, count: Int) {
            var offset = 0
            while (offset < count) {
                val read = input.read(bytes, offset, count - offset)
                if (read < 0) throw EOFException("truncated PostgreSQL tar header")
                offset += read
            }
        }

        private fun copyExactly(input: InputStream, output: OutputStream?, count: Long) {
            var remaining = count
            val buffer = ByteArray(64 * 1024)
            while (remaining > 0) {
                val read = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                if (read < 0) throw EOFException("truncated PostgreSQL tar entry")
                output?.write(buffer, 0, read)
                remaining -= read
            }
        }

        private fun runCommand(executable: Path, vararg arguments: String): String {
            val command = listOf(executable.toString()) + arguments
            val process = ProcessBuilder(command).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            check(process.waitFor(180, TimeUnit.SECONDS)) { "command did not finish: $command" }
            check(process.exitValue() == 0) { "command failed: $command\n$output" }
            return output.trim()
        }

        private fun deleteTree(path: Path) {
            if (!Files.exists(path)) return
            Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
}
