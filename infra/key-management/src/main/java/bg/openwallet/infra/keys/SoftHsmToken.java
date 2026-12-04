package bg.openwallet.infra.keys;

import static sun.security.pkcs11.wrapper.PKCS11Constants.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import sun.security.pkcs11.wrapper.CK_ATTRIBUTE;
import sun.security.pkcs11.wrapper.CK_MECHANISM;
import sun.security.pkcs11.wrapper.CK_ECDH1_DERIVE_PARAMS;
import sun.security.pkcs11.wrapper.PKCS11;

/**
 * Exact-domain PKCS#11 token operations through the pinned JDK PKCS#11 wrapper.
 *
 * <p>The module, slot and token label are deployment configuration ({@link ModuleSelection#resolve}):
 * {@code BGOW_PKCS11_LIBRARY} (+ {@code BGOW_PKCS11_LIBRARY_SHA256} for a vendor module),
 * {@code BGOW_PKCS11_SLOT} and {@code BGOW_PKCS11_TOKEN_LABEL}. The pinned SoftHSM2 module is the
 * default only outside production (case-insensitive {@code BGOW_ENVIRONMENT}) and without
 * {@code BGOW_HSM_FORBID_SOFTHSM=true}; either one refuses an absent library and any SoftHSM module.
 * The Helm chart sets {@code BGOW_HSM_FORBID_SOFTHSM=true} on every HSM pod (defense in depth next to
 * the environment check); any value other than {@code true}/{@code false} refuses the start.
 */
public class SoftHsmToken implements AutoCloseable {
    static final Path SOFTHSM_MODULE = Path.of("/usr/lib/softhsm/libsofthsm2.so");
    static final String SOFTHSM_MODULE_SHA256 = "10a23f17bc75e66a55c3a7b727ad00b6a5f3573da8841ab799e6da9cc201db7e";
    /** AWS CloudHSM Client SDK 5 vendor-defined Ed25519 signing mechanism (CKM_VENDOR_DEFINED + 0x1057). */
    static final long CKM_CLOUDHSM_EDDSA = CKM_VENDOR_DEFINED + 0x1057L;
    private static final Path CLOUDHSM_MODULE = Path.of("/opt/cloudhsm/lib/libcloudhsm_pkcs11.so");
    private static final Set<Path> PRODUCTION_LIBRARIES = Set.of(
        CLOUDHSM_MODULE,
        Path.of("/opt/hsm/lib/libCryptoki2_64.so"),
        Path.of("/opt/hsm/lib/libcs_pkcs11_R3.so"),
        Path.of("/opt/hsm/lib/libcknfast.so")
    );
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern TOKEN_LABEL = Pattern.compile("[\\x20-\\x7e]{1,32}");
    private static final int MAX_SLOT_INDEX = 1024;
    private static final byte[] ED25519_OID = {6, 3, 43, 101, 112};
    private static final byte[] P256_OID = HexFormat.of().parseHex("06082a8648ce3d030107");
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final byte[] P256_SPKI_PREFIX = HexFormat.of().parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    private final PKCS11 pkcs11;
    private final long session;
    private final long edDsaSignMechanism;
    private final Map<String, Long> privateHandles = new HashMap<>();
    private final Map<String, byte[]> publicSpkis = new HashMap<>();

    /** Package-private constructor for unit test doubles without a live PKCS#11 module. */
    SoftHsmToken() {
        this.pkcs11 = null;
        this.session = -1L;
        this.edDsaSignMechanism = CKM_EDDSA;
    }

    public SoftHsmToken(String expectedTokenLabel, Path pinFile) throws Exception {
        this(ModuleSelection.resolve(System.getenv(), expectedTokenLabel), pinFile);
    }

    SoftHsmToken(ModuleSelection selection, Path pinFile) throws Exception {
        String actual = libraryDigest(selection.library());
        if (!selection.librarySha256().equals(actual)) throw new SecurityException("PKCS#11 module digest mismatch");
        requireMountedSecretFile(pinFile, true);
        pkcs11 = PKCS11.getInstance(selection.library().toString(), "C_GetFunctionList", null, false);
        long[] present = pkcs11.C_GetSlotList(true);
        long assigned = -1;
        if (selection.slotIndex() >= 0) {
            if (selection.slotIndex() >= present.length) throw new SecurityException("configured PKCS#11 slot index is absent");
            long slot = present[selection.slotIndex()];
            if (!selection.tokenLabel().equals(new String(pkcs11.C_GetTokenInfo(slot).label).trim())) {
                throw new SecurityException("configured PKCS#11 slot holds a different token label");
            }
            assigned = slot;
        } else {
            for (long slot : present) {
                if (selection.tokenLabel().equals(new String(pkcs11.C_GetTokenInfo(slot).label).trim())) {
                    if (assigned != -1) throw new SecurityException("assigned token label is not unique");
                    assigned = slot;
                }
            }
        }
        if (assigned == -1) throw new SecurityException("assigned token is absent");
        long[] supportedMechanisms = null;
        if (selection.edDsaMechanism() == EdDsaMechanism.AUTO) {
            try {
                supportedMechanisms = pkcs11.C_GetMechanismList(assigned);
            } catch (Exception ignored) {
                // Fall back to module-based mechanism selection if mechanism listing is unavailable.
            }
        }
        this.edDsaSignMechanism = resolveEdDsaMechanism(selection.edDsaMechanism(), selection.library(), supportedMechanisms);
        session = pkcs11.C_OpenSession(assigned, CKF_SERIAL_SESSION | CKF_RW_SESSION, null, null);
        byte[] bytes = Files.readAllBytes(pinFile);
        try {
            if (bytes.length < 16 || bytes.length > 128) throw new SecurityException("token PIN length");
            char[] pin = new String(bytes, StandardCharsets.US_ASCII).toCharArray();
            try { pkcs11.C_Login(session, CKU_USER, pin); }
            finally { Arrays.fill(pin, '\0'); }
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    /** Deployment-selectable Ed25519 PKCS#11 signing mechanism (`BGOW_HSM_EDDSA_MECHANISM`). */
    enum EdDsaMechanism {
        AUTO,
        CKM_EDDSA,
        CKM_CLOUDHSM_EDDSA;

        static EdDsaMechanism parse(String raw) {
            if (raw == null || raw.isBlank()) return AUTO;
            return switch (raw.trim()) {
                case "AUTO" -> AUTO;
                case "CKM_EDDSA" -> CKM_EDDSA;
                case "CKM_CLOUDHSM_EDDSA" -> CKM_CLOUDHSM_EDDSA;
                default -> throw new SecurityException(
                    "BGOW_HSM_EDDSA_MECHANISM must be AUTO, CKM_EDDSA, or CKM_CLOUDHSM_EDDSA");
            };
        }
    }

    static long resolveEdDsaMechanism(EdDsaMechanism configured, Path library, long[] supportedMechanisms) {
        return switch (configured) {
            case CKM_EDDSA -> CKM_EDDSA;
            case CKM_CLOUDHSM_EDDSA -> CKM_CLOUDHSM_EDDSA;
            case AUTO -> {
                if (supportedMechanisms != null) {
                    boolean hasStandard = false;
                    boolean hasCloudHsm = false;
                    for (long mechanism : supportedMechanisms) {
                        if (mechanism == CKM_EDDSA) hasStandard = true;
                        else if (mechanism == CKM_CLOUDHSM_EDDSA) hasCloudHsm = true;
                    }
                    if (hasStandard) yield CKM_EDDSA;
                    if (hasCloudHsm) yield CKM_CLOUDHSM_EDDSA;
                }
                yield isCloudHsmLibrary(library) ? CKM_CLOUDHSM_EDDSA : CKM_EDDSA;
            }
        };
    }

    private static boolean isCloudHsmLibrary(Path library) {
        return library != null && (library.equals(CLOUDHSM_MODULE)
            || library.getFileName().toString().toLowerCase(Locale.ROOT).contains("cloudhsm"));
    }

    long edDsaSignMechanism() {
        return edDsaSignMechanism;
    }

    private static String libraryDigest(Path library) throws IOException {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(library)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("JDK does not provide SHA-256", impossible);
        }
    }

    /**
     * The PKCS#11 module, slot index and token label one broker process uses.
     * {@code slotIndex == -1} selects the unique present slot whose token carries {@code tokenLabel}.
     */
    record ModuleSelection(Path library, String librarySha256, int slotIndex, String tokenLabel, EdDsaMechanism edDsaMechanism) {
        ModuleSelection(Path library, String librarySha256, int slotIndex, String tokenLabel) {
            this(library, librarySha256, slotIndex, tokenLabel, EdDsaMechanism.AUTO);
        }

        static ModuleSelection resolve(Map<String, String> env, String expectedTokenLabel) {
            boolean production = BrokerEnvironment.isProduction(env);
            String forbidFlag = env.get("BGOW_HSM_FORBID_SOFTHSM");
            if (forbidFlag != null && !forbidFlag.equals("true") && !forbidFlag.equals("false")) {
                throw new SecurityException("BGOW_HSM_FORBID_SOFTHSM must be exactly true or false");
            }
            boolean forbidSoftHsm = production || "true".equals(forbidFlag);
            String configured = blankToNull(env.get("BGOW_PKCS11_LIBRARY"));
            Path library;
            String sha256;
            if (configured == null) {
                if (production) throw new SecurityException("BGOW_PKCS11_LIBRARY is required in production");
                if (forbidSoftHsm) throw new SecurityException("BGOW_PKCS11_LIBRARY is required when BGOW_HSM_FORBID_SOFTHSM=true");
                library = SOFTHSM_MODULE;
                sha256 = SOFTHSM_MODULE_SHA256;
            } else {
                library = Path.of(configured);
                if (!library.isAbsolute() || !library.normalize().equals(library)) {
                    throw new SecurityException("BGOW_PKCS11_LIBRARY must be an absolute normalized path");
                }
                String configuredDigest = blankToNull(env.get("BGOW_PKCS11_LIBRARY_SHA256"));
                Path configuredPath = library;
                String actualDigest = null;
                try {
                    library = library.toRealPath();
                    if (!Files.isRegularFile(library)) throw new SecurityException("PKCS#11 module must be a regular file");
                    if (forbidSoftHsm) actualDigest = libraryDigest(library);
                } catch (NoSuchFileException missing) {
                    if (!Files.notExists(configuredPath, LinkOption.NOFOLLOW_LINKS)) {
                        throw new SecurityException("Cannot resolve PKCS#11 module", missing);
                    }
                    // The constructor requires the library at load time, including on an unprovisioned host.
                } catch (IOException failure) {
                    throw new SecurityException("Cannot inspect PKCS#11 module", failure);
                }
                boolean softHsm = namesSoftHsm(configuredPath) || namesSoftHsm(library)
                    || SOFTHSM_MODULE_SHA256.equalsIgnoreCase(configuredDigest) || SOFTHSM_MODULE_SHA256.equals(actualDigest);
                if (forbidSoftHsm && softHsm) throw new SecurityException("SoftHSM is prohibited");
                if (production && (!PRODUCTION_LIBRARIES.contains(configuredPath) || !PRODUCTION_LIBRARIES.contains(library))) {
                    throw new SecurityException("PKCS#11 library path is outside the production allowlist");
                }
                if (configuredPath.equals(SOFTHSM_MODULE)) {
                    sha256 = SOFTHSM_MODULE_SHA256;
                } else {
                    sha256 = configuredDigest;
                    if (sha256 == null || !SHA256_HEX.matcher(sha256).matches()) {
                        throw new SecurityException("a vendor PKCS#11 module requires a pinned lowercase BGOW_PKCS11_LIBRARY_SHA256");
                    }
                }
            }
            int slotIndex = -1;
            String slot = blankToNull(env.get("BGOW_PKCS11_SLOT"));
            if (slot != null) {
                if (!slot.matches("0|[1-9][0-9]{0,3}") || Integer.parseInt(slot) > MAX_SLOT_INDEX) {
                    throw new SecurityException("BGOW_PKCS11_SLOT must be a slot list index 0.." + MAX_SLOT_INDEX);
                }
                slotIndex = Integer.parseInt(slot);
            }
            String label = blankToNull(env.get("BGOW_PKCS11_TOKEN_LABEL"));
            if (label == null) label = expectedTokenLabel;
            if (label == null || !TOKEN_LABEL.matcher(label).matches() || !label.equals(label.trim())) {
                throw new SecurityException("PKCS#11 token label must be 1..32 printable ASCII characters");
            }
            EdDsaMechanism edDsaMechanism = EdDsaMechanism.parse(env.get("BGOW_HSM_EDDSA_MECHANISM"));
            return new ModuleSelection(library, sha256, slotIndex, label, edDsaMechanism);
        }

        private static boolean namesSoftHsm(Path path) {
            return path.equals(SOFTHSM_MODULE) || path.getFileName().toString().toLowerCase(Locale.ROOT).contains("softhsm");
        }

        private static String blankToNull(String value) {
            return value == null || value.isBlank() ? null : value;
        }
    }

    private static final Set<PosixFilePermission> MODE_0400 = Set.of(PosixFilePermission.OWNER_READ);
    private static final Set<PosixFilePermission> MODE_0440 = Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.GROUP_READ);
    private static final Set<PosixFilePermission> MODE_0600 = Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    /**
     * A mounted secret file: mode 0400, 0440 (Kubernetes secret volume with fsGroup) or 0600, at
     * most 64 KiB, and either a regular non-symlink file or the Kubernetes atomic-writer layout
     * ({@code dir/name -> ..data/name}, {@code dir/..data -> ..<timestamp>}) whose real file stays
     * inside the same mount directory. With {@code requireTmpfs} the file must be memory-backed.
     */
    public static Path requireMountedSecretFile(Path file, boolean requireTmpfs) throws java.io.IOException {
        Path absolute = file.toAbsolutePath().normalize();
        Path real;
        if (Files.isSymbolicLink(absolute)) {
            Path directory = absolute.getParent();
            Path name = absolute.getFileName();
            Path link = Files.readSymbolicLink(absolute);
            Path dataLink = directory.resolve("..data");
            if (!link.equals(Path.of("..data").resolve(name)) || !Files.isSymbolicLink(dataLink)) {
                throw new SecurityException("secret file symlink is not a Kubernetes atomic-writer projection");
            }
            Path dataTarget = Files.readSymbolicLink(dataLink);
            if (dataTarget.isAbsolute() || dataTarget.getNameCount() != 1 || !dataTarget.toString().startsWith("..")
                || dataTarget.toString().equals("..") || dataTarget.toString().equals("..data")) {
                throw new SecurityException("secret file projection escapes its mount directory");
            }
            real = directory.resolve(dataTarget).resolve(name);
            if (!real.toRealPath().equals(absolute.toRealPath())
                || !real.toRealPath().getParent().getParent().equals(directory.toRealPath())) {
                throw new SecurityException("secret file projection escapes its mount directory");
            }
        } else {
            real = absolute;
        }
        if (!Files.isRegularFile(real, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(real)) {
            throw new SecurityException("secret file must be a regular file");
        }
        Set<PosixFilePermission> mode = Files.getPosixFilePermissions(real, LinkOption.NOFOLLOW_LINKS);
        if (!mode.equals(MODE_0400) && !mode.equals(MODE_0440) && !mode.equals(MODE_0600)) {
            throw new SecurityException("secret file must be 0400, 0440 or 0600");
        }
        long size = Files.size(real);
        if (size < 1 || size > 65_536) throw new SecurityException("secret file is empty or exceeds size limit");
        if (requireTmpfs && !"tmpfs".equals(Files.getFileStore(real).type())) {
            throw new SecurityException("secret file must be on tmpfs");
        }
        return real;
    }

    public synchronized byte[] provision(String keyId) throws Exception {
        if (publicSpkis.containsKey(keyId)) return publicSpkis.get(keyId).clone();
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        long[] publicObjects = find(CKO_PUBLIC_KEY, id);
        long[] privateObjects = find(CKO_PRIVATE_KEY, id);
        if (publicObjects.length != privateObjects.length || publicObjects.length > 1) {
            throw new SecurityException("partial or duplicate Ed25519 token key");
        }
        long publicHandle;
        long privateHandle;
        if (publicObjects.length == 1) {
            publicHandle = publicObjects[0];
            privateHandle = privateObjects[0];
        } else {
            CK_ATTRIBUTE[] publicTemplate = {
                new CK_ATTRIBUTE(CKA_TOKEN, true),
                new CK_ATTRIBUTE(CKA_VERIFY, true),
                new CK_ATTRIBUTE(CKA_EC_PARAMS, ED25519_OID),
                new CK_ATTRIBUTE(CKA_ID, id),
                new CK_ATTRIBUTE(CKA_LABEL, keyId.toCharArray()),
            };
            CK_ATTRIBUTE[] privateTemplate = {
                new CK_ATTRIBUTE(CKA_TOKEN, true),
                new CK_ATTRIBUTE(CKA_PRIVATE, true),
                new CK_ATTRIBUTE(CKA_SENSITIVE, true),
                new CK_ATTRIBUTE(CKA_EXTRACTABLE, false),
                new CK_ATTRIBUTE(CKA_SIGN, true),
                new CK_ATTRIBUTE(CKA_ID, id),
                new CK_ATTRIBUTE(CKA_LABEL, keyId.toCharArray()),
            };
            long[] pair = pkcs11.C_GenerateKeyPair(session, new CK_MECHANISM(CKM_EC_EDWARDS_KEY_PAIR_GEN), publicTemplate, privateTemplate);
            publicHandle = pair[0];
            privateHandle = pair[1];
        }
        CK_ATTRIBUTE[] point = {new CK_ATTRIBUTE(CKA_EC_POINT)};
        pkcs11.C_GetAttributeValue(session, publicHandle, point);
        byte[] derPoint = point[0].getByteArray();
        if (derPoint.length != 34 || derPoint[0] != 4 || derPoint[1] != 32) {
            throw new SecurityException("unexpected Ed25519 public-point encoding");
        }
        byte[] spki = Arrays.copyOf(ED25519_SPKI_PREFIX, ED25519_SPKI_PREFIX.length + 32);
        System.arraycopy(derPoint, 2, spki, ED25519_SPKI_PREFIX.length, 32);
        assertNonExtractable(privateHandle);
        privateHandles.put(keyId, privateHandle);
        publicSpkis.put(keyId, spki);
        return spki.clone();
    }

    public synchronized byte[] provisionP256(String keyId) throws Exception {
        if (publicSpkis.containsKey(keyId)) return publicSpkis.get(keyId).clone();
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        long[] publicObjects = find(CKO_PUBLIC_KEY, id);
        long[] privateObjects = find(CKO_PRIVATE_KEY, id);
        if (publicObjects.length != privateObjects.length || publicObjects.length > 1) {
            throw new SecurityException("partial or duplicate P-256 token key");
        }
        long publicHandle;
        long privateHandle;
        if (publicObjects.length == 1) {
            publicHandle = publicObjects[0];
            privateHandle = privateObjects[0];
        } else {
            CK_ATTRIBUTE[] publicTemplate = {
                new CK_ATTRIBUTE(CKA_TOKEN, true), new CK_ATTRIBUTE(CKA_VERIFY, true),
                new CK_ATTRIBUTE(CKA_EC_PARAMS, P256_OID), new CK_ATTRIBUTE(CKA_ID, id),
                new CK_ATTRIBUTE(CKA_LABEL, keyId.toCharArray()),
            };
            CK_ATTRIBUTE[] privateTemplate = {
                new CK_ATTRIBUTE(CKA_TOKEN, true), new CK_ATTRIBUTE(CKA_PRIVATE, true),
                new CK_ATTRIBUTE(CKA_SENSITIVE, true), new CK_ATTRIBUTE(CKA_EXTRACTABLE, false),
                new CK_ATTRIBUTE(CKA_SIGN, true), new CK_ATTRIBUTE(CKA_DERIVE, true),
                new CK_ATTRIBUTE(CKA_ID, id), new CK_ATTRIBUTE(CKA_LABEL, keyId.toCharArray()),
            };
            long[] pair = pkcs11.C_GenerateKeyPair(session, new CK_MECHANISM(CKM_EC_KEY_PAIR_GEN), publicTemplate, privateTemplate);
            publicHandle = pair[0];
            privateHandle = pair[1];
        }
        assertNonExtractable(privateHandle);
        CK_ATTRIBUTE[] point = {new CK_ATTRIBUTE(CKA_EC_POINT)};
        pkcs11.C_GetAttributeValue(session, publicHandle, point);
        byte[] derPoint = point[0].getByteArray();
        if (derPoint.length != 67 || derPoint[0] != 4 || derPoint[1] != 65 || derPoint[2] != 4) {
            throw new SecurityException("unexpected P-256 public-point encoding");
        }
        byte[] spki = Arrays.copyOf(P256_SPKI_PREFIX, P256_SPKI_PREFIX.length + 65);
        System.arraycopy(derPoint, 2, spki, P256_SPKI_PREFIX.length, 65);
        privateHandles.put(keyId, privateHandle);
        publicSpkis.put(keyId, spki);
        return spki.clone();
    }

    /** Reattach a previously generated CA object; normal mode never mints a replacement. */
    public synchronized byte[] loadExistingP256(String keyId) throws Exception {
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        if (find(CKO_PUBLIC_KEY, id).length != 1 || find(CKO_PRIVATE_KEY, id).length != 1) {
            throw new SecurityException("existing CA token key is absent or duplicated");
        }
        return provisionP256(keyId);
    }

    /** A missing lifecycle record must never silently adopt or replace an old token object. */
    public synchronized void requireAbsent(String keyId) throws Exception {
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        if (find(CKO_PUBLIC_KEY, id).length != 0 || find(CKO_PRIVATE_KEY, id).length != 0 ||
            find(CKO_SECRET_KEY, id).length != 0) {
            throw new SecurityException("token key exists without lifecycle record");
        }
    }

    public synchronized byte[] loadExistingEd25519(String keyId) throws Exception {
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        if (find(CKO_PUBLIC_KEY, id).length != 1 || find(CKO_PRIVATE_KEY, id).length != 1) {
            throw new SecurityException("existing Ed25519 token key is absent or duplicated");
        }
        return provision(keyId);
    }

    public synchronized void requirePublicRetainedWithoutPrivate(String keyId) throws Exception {
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        if (find(CKO_PUBLIC_KEY, id).length != 1 || find(CKO_PRIVATE_KEY, id).length != 0) {
            throw new SecurityException("destroyed private key or retained public history has wrong token state");
        }
    }

    public synchronized void provisionSecret(String keyId, boolean hmac) throws Exception {
        if (privateHandles.containsKey(keyId)) return;
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        long[] existing = find(CKO_SECRET_KEY, id);
        if (existing.length > 1) throw new SecurityException("duplicate token secret key");
        long key;
        if (existing.length == 1) {
            key = existing[0];
        } else {
            CK_ATTRIBUTE[] template = {
                new CK_ATTRIBUTE(CKA_TOKEN, true), new CK_ATTRIBUTE(CKA_PRIVATE, true),
                new CK_ATTRIBUTE(CKA_SENSITIVE, true), new CK_ATTRIBUTE(CKA_EXTRACTABLE, false),
                new CK_ATTRIBUTE(CKA_VALUE_LEN, 32L), new CK_ATTRIBUTE(CKA_ID, id),
                new CK_ATTRIBUTE(CKA_LABEL, keyId.toCharArray()),
                new CK_ATTRIBUTE(CKA_SIGN, hmac), new CK_ATTRIBUTE(CKA_ENCRYPT, !hmac),
                new CK_ATTRIBUTE(CKA_DECRYPT, !hmac),
            };
            key = pkcs11.C_GenerateKey(session, new CK_MECHANISM(hmac ? CKM_GENERIC_SECRET_KEY_GEN : CKM_AES_KEY_GEN), template);
        }
        assertNonExtractable(key);
        privateHandles.put(keyId, key);
    }

    /** Recovery may reattach only an existing non-extractable token object. */
    public synchronized void loadExistingSecret(String keyId) throws Exception {
        loadExistingSecret(keyId, false);
    }

    public synchronized void loadExistingSecret(String keyId, boolean hmac) throws Exception {
        if (privateHandles.containsKey(keyId)) return;
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        long[] existing = find(CKO_SECRET_KEY, id);
        if (existing.length != 1) throw new SecurityException("existing token secret key is absent or duplicated");
        CK_ATTRIBUTE[] attributes = {
            new CK_ATTRIBUTE(CKA_KEY_TYPE), new CK_ATTRIBUTE(CKA_ENCRYPT), new CK_ATTRIBUTE(CKA_DECRYPT),
            new CK_ATTRIBUTE(CKA_SIGN),
        };
        pkcs11.C_GetAttributeValue(session, existing[0], attributes);
        boolean policy = hmac
            ? attributes[0].getLong() == CKK_GENERIC_SECRET && attributes[3].getBoolean()
            : attributes[0].getLong() == CKK_AES && attributes[1].getBoolean() && attributes[2].getBoolean();
        if (!policy) throw new SecurityException("existing token secret key has wrong operation policy");
        assertNonExtractable(existing[0]);
        privateHandles.put(keyId, existing[0]);
    }

    public synchronized byte[] signP256(String keyId, byte[] message) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(message);
        return signP256Digest(keyId, digest);
    }

    /** SPIRE KeyManager supplies a SHA-256 digest to crypto.Signer; do not hash it twice. */
    public synchronized byte[] signP256Digest(String keyId, byte[] digest) throws Exception {
        if (digest.length != 32) throw new IllegalArgumentException("P-256 SHA-256 digest length");
        long key = requireKey(keyId);
        pkcs11.C_SignInit(session, new CK_MECHANISM(CKM_ECDSA), key);
        byte[] raw = pkcs11.C_Sign(session, digest);
        if (raw.length != 64) throw new SecurityException("unexpected P-256 signature length");
        return derEcdsa(raw);
    }

    public synchronized byte[] hmac(String keyId, byte[] message) throws Exception {
        pkcs11.C_SignInit(session, new CK_MECHANISM(CKM_SHA256_HMAC), requireKey(keyId));
        byte[] mac = pkcs11.C_Sign(session, message);
        if (mac.length != 32) throw new SecurityException("unexpected HMAC length");
        return mac;
    }

    public synchronized byte[] encrypt(String keyId, byte[] nonce, byte[] aad, byte[] plaintext) throws Exception {
        if (nonce.length != 12) throw new IllegalArgumentException("AES-GCM nonce length");
        pkcs11.C_EncryptInit(session, new CK_MECHANISM(CKM_AES_GCM, new sun.security.pkcs11.wrapper.CK_GCM_PARAMS(128, nonce.clone(), aad.clone())), requireKey(keyId));
        byte[] output = new byte[plaintext.length + 32];
        int count = pkcs11.C_Encrypt(session, 0L, plaintext, 0, plaintext.length, 0L, output, 0, output.length);
        return Arrays.copyOf(output, count);
    }

    public synchronized byte[] decrypt(String keyId, byte[] nonce, byte[] aad, byte[] ciphertext) throws Exception {
        if (nonce.length != 12) throw new IllegalArgumentException("AES-GCM nonce length");
        pkcs11.C_DecryptInit(session, new CK_MECHANISM(CKM_AES_GCM, new sun.security.pkcs11.wrapper.CK_GCM_PARAMS(128, nonce.clone(), aad.clone())), requireKey(keyId));
        byte[] output = new byte[ciphertext.length + 32];
        int count = pkcs11.C_Decrypt(session, 0L, ciphertext, 0, ciphertext.length, 0L, output, 0, output.length);
        return Arrays.copyOf(output, count);
    }

    /** RFC 7518 ECDH-ES: Z is never extracted, and the CEK never leaves this broker process. */
    public synchronized byte[] decryptEcdhEs(String keyId, byte[] peerSpki, String enc,
                                              byte[] apu, byte[] apv, byte[] nonce,
                                              byte[] aad, byte[] ciphertext) throws Exception {
        int bits = switch (enc) {
            case "A128GCM" -> 128;
            case "A256GCM" -> 256;
            default -> throw new IllegalArgumentException("unsupported JWE content encryption");
        };
        if (peerSpki.length != P256_SPKI_PREFIX.length + 65 ||
            !Arrays.equals(Arrays.copyOf(peerSpki, P256_SPKI_PREFIX.length), P256_SPKI_PREFIX) ||
            peerSpki[P256_SPKI_PREFIX.length] != 4 || nonce.length != 12 || ciphertext.length < 16 ||
            apu.length != 16 || apv.length == 0 || apv.length > 1024) {
            throw new IllegalArgumentException("invalid ECDH-ES envelope");
        }
        byte[] point = Arrays.copyOfRange(peerSpki, P256_SPKI_PREFIX.length, peerSpki.length);
        CK_ATTRIBUTE[] secretTemplate = {
            new CK_ATTRIBUTE(CKA_CLASS, CKO_SECRET_KEY),
            new CK_ATTRIBUTE(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            new CK_ATTRIBUTE(CKA_TOKEN, false), new CK_ATTRIBUTE(CKA_PRIVATE, true),
            new CK_ATTRIBUTE(CKA_SENSITIVE, true), new CK_ATTRIBUTE(CKA_EXTRACTABLE, false),
            new CK_ATTRIBUTE(CKA_VALUE_LEN, 32L),
        };
        long shared = pkcs11.C_DeriveKey(session,
            new CK_MECHANISM(CKM_ECDH1_DERIVE, new CK_ECDH1_DERIVE_PARAMS(CKD_NULL, null, point)),
            requireKey(keyId), secretTemplate);
        try {
            assertNonExtractable(shared);
            // RFC 7518 4.6.2 uses Concat KDF: SHA-256(0x00000001 || Z || OtherInfo).
            // PKCS#11's CKD_SHA256_KDF is X9.63 and is not a substitute.
            byte[] otherInfo = joseConcatOtherInfo(enc, apu, apv, bits);
            pkcs11.C_DigestInit(session, new CK_MECHANISM(CKM_SHA256));
            byte[] counter = {0, 0, 0, 1};
            pkcs11.C_DigestUpdate(session, 0L, counter, 0, counter.length);
            pkcs11.C_DigestKey(session, shared);
            pkcs11.C_DigestUpdate(session, 0L, otherInfo, 0, otherInfo.length);
            byte[] digest = new byte[32];
            int digestLength = pkcs11.C_DigestFinal(session, digest, 0, digest.length);
            if (digestLength != 32) throw new SecurityException("unexpected ECDH-ES digest length");
            byte[] cek = Arrays.copyOf(digest, bits / 8);
            Arrays.fill(digest, (byte) 0);
            long aes = -1;
            try {
                CK_ATTRIBUTE[] aesTemplate = {
                    new CK_ATTRIBUTE(CKA_CLASS, CKO_SECRET_KEY), new CK_ATTRIBUTE(CKA_KEY_TYPE, CKK_AES),
                    new CK_ATTRIBUTE(CKA_TOKEN, false), new CK_ATTRIBUTE(CKA_PRIVATE, true),
                    new CK_ATTRIBUTE(CKA_SENSITIVE, true), new CK_ATTRIBUTE(CKA_EXTRACTABLE, false),
                    new CK_ATTRIBUTE(CKA_DECRYPT, true), new CK_ATTRIBUTE(CKA_VALUE, cek),
                };
                aes = pkcs11.C_CreateObject(session, aesTemplate);
                assertNonExtractable(aes);
                pkcs11.C_DecryptInit(session, new CK_MECHANISM(CKM_AES_GCM,
                    new sun.security.pkcs11.wrapper.CK_GCM_PARAMS(128, nonce.clone(), aad.clone())), aes);
                byte[] output = new byte[ciphertext.length + 32];
                int count = pkcs11.C_Decrypt(session, 0L, ciphertext, 0, ciphertext.length,
                    0L, output, 0, output.length);
                return Arrays.copyOf(output, count);
            } finally {
                Arrays.fill(cek, (byte) 0);
                if (aes != -1) pkcs11.C_DestroyObject(session, aes);
            }
        } finally {
            pkcs11.C_DestroyObject(session, shared);
        }
    }

    /** RFC 7518 Section 4.6.2 OtherInfo, shared by the token path and Appendix C vector test. */
    public static byte[] joseConcatOtherInfo(String enc, byte[] apu, byte[] apv, int bits) {
        if (!(enc.equals("A128GCM") && bits == 128 || enc.equals("A256GCM") && bits == 256)) {
            throw new IllegalArgumentException("wrong direct ECDH-ES content encryption length");
        }
        byte[] algorithm = enc.getBytes(StandardCharsets.US_ASCII);
        byte[] result = new byte[4 + algorithm.length + 4 + apu.length + 4 + apv.length + 4];
        java.nio.ByteBuffer info = java.nio.ByteBuffer.wrap(result);
        info.putInt(algorithm.length).put(algorithm);
        info.putInt(apu.length).put(apu);
        info.putInt(apv.length).put(apv);
        info.putInt(bits);
        return result;
    }

    public synchronized void destroy(String keyId) throws Exception {
        Long privateHandle = privateHandles.get(keyId);
        if (privateHandle == null) throw new SecurityException("unknown token key");
        pkcs11.C_DestroyObject(session, privateHandle);
        privateHandles.remove(keyId);
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        for (long publicHandle : find(CKO_PUBLIC_KEY, id)) pkcs11.C_DestroyObject(session, publicHandle);
        publicSpkis.remove(keyId);
    }

    /**
     * Destroys every token object of this id, including one an earlier process created and this one never loaded
     * (a lifecycle sweep after a restart); idempotent, and true only if something was destroyed.
     */
    public synchronized boolean destroyIfPresent(String keyId) throws Exception {
        privateHandles.remove(keyId);
        publicSpkis.remove(keyId);
        byte[] id = MessageDigest.getInstance("SHA-256").digest(keyId.getBytes(StandardCharsets.UTF_8));
        boolean destroyed = false;
        for (long objectClass : new long[] {CKO_SECRET_KEY, CKO_PRIVATE_KEY, CKO_PUBLIC_KEY}) {
            for (long[] found = find(objectClass, id); found.length > 0; found = find(objectClass, id)) {
                for (long handle : found) pkcs11.C_DestroyObject(session, handle);
                destroyed = true;
            }
        }
        return destroyed;
    }

    /** Destroy private signing custody while retaining the public verification object. */
    public synchronized void destroyPrivateRetainingPublic(String keyId) throws Exception {
        Long privateHandle = privateHandles.get(keyId);
        if (privateHandle == null) throw new SecurityException("unknown token private key");
        pkcs11.C_DestroyObject(session, privateHandle);
        privateHandles.remove(keyId);
        publicSpkis.remove(keyId);
    }

    private long requireKey(String keyId) {
        Long handle = privateHandles.get(keyId);
        if (handle == null) throw new SecurityException("token key was not provisioned");
        return handle;
    }

    private void assertNonExtractable(long handle) throws Exception {
        CK_ATTRIBUTE[] attributes = {new CK_ATTRIBUTE(CKA_EXTRACTABLE), new CK_ATTRIBUTE(CKA_SENSITIVE)};
        pkcs11.C_GetAttributeValue(session, handle, attributes);
        if (attributes[0].getBoolean() || !attributes[1].getBoolean()) {
            throw new SecurityException("token key is exportable or non-sensitive");
        }
    }

    private static final java.math.BigInteger P256_ORDER = new java.math.BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
    private static final java.math.BigInteger P256_HALF_ORDER = P256_ORDER.shiftRight(1);

    static byte[] derEcdsa(byte[] raw) {
        if (raw == null || raw.length != 64) {
            throw new SecurityException("unexpected P-256 signature length");
        }
        java.math.BigInteger rInt = new java.math.BigInteger(1, Arrays.copyOfRange(raw, 0, 32));
        java.math.BigInteger sInt = new java.math.BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
        if (rInt.signum() <= 0 || rInt.compareTo(P256_ORDER) >= 0 ||
            sInt.signum() <= 0 || sInt.compareTo(P256_ORDER) >= 0) {
            throw new SecurityException("P-256 signature component out of range");
        }
        if (sInt.compareTo(P256_HALF_ORDER) > 0) {
            sInt = P256_ORDER.subtract(sInt);
        }
        byte[] r = rInt.toByteArray();
        byte[] s = sInt.toByteArray();
        byte[] result = new byte[2 + 2 + r.length + 2 + s.length];
        int i = 0; result[i++] = 0x30; result[i++] = (byte)(result.length - 2);
        result[i++] = 2; result[i++] = (byte)r.length; System.arraycopy(r, 0, result, i, r.length); i += r.length;
        result[i++] = 2; result[i++] = (byte)s.length; System.arraycopy(s, 0, result, i, s.length);
        return result;
    }

    public synchronized byte[] sign(String keyId, byte[] message) throws Exception {
        Long key = privateHandles.get(keyId);
        if (key == null) throw new SecurityException("Ed25519 key was not provisioned");
        pkcs11.C_SignInit(session, new CK_MECHANISM(edDsaSignMechanism), key);
        byte[] signature = pkcs11.C_Sign(session, message.clone());
        if (signature.length != 64) throw new SecurityException("unexpected Ed25519 signature length");
        return signature;
    }

    private long[] find(long objectClass, byte[] id) throws Exception {
        pkcs11.C_FindObjectsInit(session, new CK_ATTRIBUTE[]{new CK_ATTRIBUTE(CKA_CLASS, objectClass), new CK_ATTRIBUTE(CKA_ID, id)});
        try { return pkcs11.C_FindObjects(session, 2); }
        finally { pkcs11.C_FindObjectsFinal(session); }
    }

    @Override public synchronized void close() throws Exception {
        privateHandles.clear();
        publicSpkis.clear();
        pkcs11.C_CloseSession(session);
    }
}
