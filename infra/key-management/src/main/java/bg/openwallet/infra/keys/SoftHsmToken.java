package bg.openwallet.infra.keys;

import static sun.security.pkcs11.wrapper.PKCS11Constants.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import sun.security.pkcs11.wrapper.CK_ATTRIBUTE;
import sun.security.pkcs11.wrapper.CK_MECHANISM;
import sun.security.pkcs11.wrapper.CK_ECDH1_DERIVE_PARAMS;
import sun.security.pkcs11.wrapper.PKCS11;

/** Exact-domain SoftHSM2 token operations through the pinned JDK PKCS#11 wrapper. */
public class SoftHsmToken implements AutoCloseable {
    private static final Path MODULE = Path.of("/usr/lib/softhsm/libsofthsm2.so");
    private static final String MODULE_SHA256 = "10a23f17bc75e66a55c3a7b727ad00b6a5f3573da8841ab799e6da9cc201db7e";
    private static final byte[] ED25519_OID = {6, 3, 43, 101, 112};
    private static final byte[] P256_OID = HexFormat.of().parseHex("06082a8648ce3d030107");
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final byte[] P256_SPKI_PREFIX = HexFormat.of().parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    private final PKCS11 pkcs11;
    private final long session;
    private final Map<String, Long> privateHandles = new HashMap<>();
    private final Map<String, byte[]> publicSpkis = new HashMap<>();

    /** Package-private constructor for unit test doubles without a live PKCS#11 module. */
    SoftHsmToken() {
        this.pkcs11 = null;
        this.session = -1L;
    }

    public SoftHsmToken(String expectedTokenLabel, Path pinFile) throws Exception {
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(MODULE)));
        if (!MODULE_SHA256.equals(actual)) throw new SecurityException("SoftHSM2 module digest mismatch");
        if (!"tmpfs".equals(Files.getFileStore(pinFile).type()) ||
            !Files.getPosixFilePermissions(pinFile).equals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))) {
            throw new SecurityException("token PIN must be a 0600 tmpfs file");
        }
        pkcs11 = PKCS11.getInstance(MODULE.toString(), "C_GetFunctionList", null, false);
        long assigned = -1;
        for (long slot : pkcs11.C_GetSlotList(true)) {
            if (expectedTokenLabel.equals(new String(pkcs11.C_GetTokenInfo(slot).label).trim())) {
                if (assigned != -1) throw new SecurityException("assigned token label is not unique");
                assigned = slot;
            }
        }
        if (assigned == -1) throw new SecurityException("assigned token is absent");
        session = pkcs11.C_OpenSession(assigned, CKF_SERIAL_SESSION | CKF_RW_SESSION, null, null);
        byte[] bytes = Files.readAllBytes(pinFile);
        try {
            if (bytes.length < 16 || bytes.length > 128) throw new SecurityException("token PIN length");
            char[] pin = new String(bytes, StandardCharsets.US_ASCII).toCharArray();
            try { pkcs11.C_Login(session, CKU_USER, pin); }
            finally { Arrays.fill(pin, '\0'); }
        } finally { Arrays.fill(bytes, (byte) 0); }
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
        pkcs11.C_SignInit(session, new CK_MECHANISM(CKM_EDDSA), key);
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
