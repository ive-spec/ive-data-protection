package ar.ive.spec.protection;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * A DATUM THAT COMES BACK TO WHOEVER IS RESPONSIBLE FOR IT, ENCRYPTED WITH
 * ITS PUBLIC KEY ({@code inboundTechnique: asymmetricEncryption}).
 *
 * <p>The form on the wire is a compact JWE (RFC 7516): {@code alg}
 * RSA-OAEP-256, {@code enc} A256GCM, and the {@code kid} of the key in the
 * protected header. What is encrypted is the JSON of the value, so a number
 * or a date comes back with its type.</p>
 *
 * <p>Done with the platform's own cryptography (JCA), so the library still
 * declares no runtime dependency. A JOSE library could not be used here
 * anyway: they ask for the private key, and {@link InboundKeys} only
 * unwraps.</p>
 */
public final class Inbound {

    /** The key management algorithm. */
    public static final String ALG = "RSA-OAEP-256";
    /** The content encryption algorithm. */
    public static final String ENC = "A256GCM";

    private static final int CEK_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Decoder B64 = Base64.getUrlDecoder();
    private static final Base64.Encoder B64E = Base64.getUrlEncoder().withoutPadding();

    private Inbound() {
    }

    /**
     * The JSON of the value, out of the JWE it arrived as.
     *
     * @throws InboundKeyUnknownException when it names a key this system
     *         does not have
     * @throws InboundTechniqueNotReversibleException when it does not revert:
     *         in clear, broken, other algorithms, or another key
     */
    public static String revert(String value, InboundKeys keys) {
        Objects.requireNonNull(keys, "There are no inbound keys (InboundKeys): nothing can be reverted.");
        if (value == null) throw new InboundTechniqueNotReversibleException("there is no value");
        String[] parts = value.split("\\.", -1);
        if (parts.length != 5) {
            throw new InboundTechniqueNotReversibleException("it is not a compact JWE (it arrived in clear, or broken)");
        }
        Map<String, String> header = header(decode(parts[0], "protected header"));
        if (!ALG.equals(header.get("alg"))) {
            throw new InboundTechniqueNotReversibleException("its alg is '" + header.get("alg") + "' and only " + ALG + " is accepted");
        }
        if (!ENC.equals(header.get("enc"))) {
            throw new InboundTechniqueNotReversibleException("its enc is '" + header.get("enc") + "' and only " + ENC + " is accepted");
        }
        if (header.containsKey("zip")) throw new InboundTechniqueNotReversibleException("it is compressed (zip), which is not accepted");
        if (header.containsKey("crit")) throw new InboundTechniqueNotReversibleException("it declares critical header parameters (crit), which are not understood");
        String kid = header.get("kid");
        if (kid == null || kid.isEmpty()) throw new InboundTechniqueNotReversibleException("it does not say which key it was encrypted with (kid)");

        byte[] encryptedKey = decode(parts[1], "encrypted key");
        byte[] iv = decode(parts[2], "initialization vector");
        byte[] cipherText = decode(parts[3], "ciphertext");
        byte[] tag = decode(parts[4], "authentication tag");
        if (iv.length != IV_BYTES || tag.length != TAG_BYTES) {
            throw new InboundTechniqueNotReversibleException("its initialization vector or its authentication tag has the wrong length");
        }

        byte[] cek;
        try {
            cek = keys.unwrap(kid, encryptedKey);
            if (cek == null) throw new InboundKeyUnknownException(kid);
        } catch (InboundKeyUnknownException unknown) {
            throw unknown;
        } catch (InboundTechniqueNotReversibleException notUnwrapped) {
            // RFC 7516 §11.5: a key that does not unwrap goes on with a random
            // one, so the failure looks the same as a wrong tag and says
            // nothing about the RSA padding.
            cek = null;
        }
        if (cek == null || cek.length != CEK_BYTES) cek = random(CEK_BYTES);

        try {
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(TAG_BYTES * 8, iv));
            gcm.updateAAD(parts[0].getBytes(StandardCharsets.US_ASCII));
            byte[] both = Arrays.copyOf(cipherText, cipherText.length + tag.length);
            System.arraycopy(tag, 0, both, cipherText.length, tag.length);
            return new String(gcm.doFinal(both), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new InboundTechniqueNotReversibleException("it does not decrypt with the key it names ('" + kid + "')");
        } finally {
            Arrays.fill(cek, (byte) 0);
        }
    }

    /**
     * The JSON of a value, encrypted for whoever publishes {@code key} as
     * {@code kid}: what a sender (an SDK) does before sending.
     */
    public static String encrypt(String json, String kid, RSAPublicKey key) {
        Objects.requireNonNull(json, "json");
        Objects.requireNonNull(kid, "kid");
        Objects.requireNonNull(key, "key");
        String protectedHeader = B64E.encodeToString(("{\"alg\":\"" + ALG + "\",\"enc\":\"" + ENC + "\",\"kid\":"
                + quote(kid) + "}").getBytes(StandardCharsets.UTF_8));
        byte[] cek = random(CEK_BYTES);
        byte[] iv = random(IV_BYTES);
        try {
            Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
            rsa.init(Cipher.ENCRYPT_MODE, key, oaep());
            byte[] encryptedKey = rsa.doFinal(cek);
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(TAG_BYTES * 8, iv));
            gcm.updateAAD(protectedHeader.getBytes(StandardCharsets.US_ASCII));
            byte[] both = gcm.doFinal(json.getBytes(StandardCharsets.UTF_8));
            byte[] cipherText = Arrays.copyOf(both, both.length - TAG_BYTES);
            byte[] tag = Arrays.copyOfRange(both, both.length - TAG_BYTES, both.length);
            return protectedHeader + "." + B64E.encodeToString(encryptedKey) + "." + B64E.encodeToString(iv)
                    + "." + B64E.encodeToString(cipherText) + "." + B64E.encodeToString(tag);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("The value could not be encrypted for the key '" + kid + "'.", e);
        } finally {
            Arrays.fill(cek, (byte) 0);
        }
    }

    /** A public key as a JWK for encryption ({@code "use": "enc"}). */
    public static String publicJwk(String kid, RSAPublicKey key) {
        return "{\"kty\":\"RSA\",\"use\":\"enc\",\"alg\":\"" + ALG + "\",\"kid\":" + quote(kid)
                + ",\"n\":\"" + B64E.encodeToString(unsigned(key.getModulus()))
                + "\",\"e\":\"" + B64E.encodeToString(unsigned(key.getPublicExponent())) + "\"}";
    }

    /** A JWK Set out of JWKs, the first one being the current key. */
    public static String keySet(List<String> jwks) {
        return "{\"keys\":[" + String.join(",", jwks) + "]}";
    }

    /** RSA-OAEP with SHA-256 for both the digest and MGF1: what RSA-OAEP-256 means. */
    static OAEPParameterSpec oaep() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    }

    private static byte[] random(int n) {
        byte[] bytes = new byte[n];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    private static byte[] decode(String part, String what) {
        try {
            return B64.decode(part);
        } catch (IllegalArgumentException e) {
            throw new InboundTechniqueNotReversibleException("its " + what + " is not base64url");
        }
    }

    private static String quote(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : text.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    /**
     * The protected header: a JSON object. Its string members are kept; any
     * other member is kept by name with a null value, enough to refuse what
     * is not understood ({@code crit}, {@code zip}).
     */
    static Map<String, String> header(byte[] json) {
        String s = new String(json, StandardCharsets.UTF_8);
        Map<String, String> out = new LinkedHashMap<>();
        int[] at = {0};
        try {
            skip(s, at);
            expect(s, at, '{');
            skip(s, at);
            if (peek(s, at) == '}') return out;
            while (true) {
                skip(s, at);
                String name = string(s, at);
                skip(s, at);
                expect(s, at, ':');
                skip(s, at);
                if (peek(s, at) == '"') out.put(name, string(s, at));
                else { skipValue(s, at); out.put(name, null); }
                skip(s, at);
                char c = s.charAt(at[0]++);
                if (c == '}') break;
                if (c != ',') throw new IllegalArgumentException();
            }
            skip(s, at);
            if (at[0] != s.length()) throw new IllegalArgumentException();
            return out;
        } catch (RuntimeException e) {
            throw new InboundTechniqueNotReversibleException("its protected header is not a JSON object");
        }
    }

    private static void skip(String s, int[] at) {
        while (at[0] < s.length() && Character.isWhitespace(s.charAt(at[0]))) at[0]++;
    }

    private static char peek(String s, int[] at) {
        return s.charAt(at[0]);
    }

    private static void expect(String s, int[] at, char c) {
        if (s.charAt(at[0]++) != c) throw new IllegalArgumentException();
    }

    private static String string(String s, int[] at) {
        expect(s, at, '"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = s.charAt(at[0]++);
            if (c == '"') return out.toString();
            if (c != '\\') { out.append(c); continue; }
            char e = s.charAt(at[0]++);
            switch (e) {
                case '"', '\\', '/' -> out.append(e);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> { out.append((char) Integer.parseInt(s.substring(at[0], at[0] + 4), 16)); at[0] += 4; }
                default -> throw new IllegalArgumentException();
            }
        }
    }

    /** Any JSON value that is not a string: nested objects and arrays included. */
    private static void skipValue(String s, int[] at) {
        int depth = 0;
        while (true) {
            char c = s.charAt(at[0]);
            if (c == '"') { string(s, at); if (depth == 0) return; continue; }
            if (c == '{' || c == '[') depth++;
            else if (c == '}' || c == ']') { if (depth == 0) return; depth--; }
            else if (c == ',' && depth == 0) return;
            at[0]++;
            if (depth == 0 && (c == '}' || c == ']')) return;
        }
    }
}
