package ar.ive.spec.protection;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;

/**
 * INBOUND KEYS FROM PEM FILES (PKCS#8 RSA private keys), keyed by their
 * {@code kid}. For trying the technique locally: the private key lives in a
 * file, which a key manager exists to avoid. So it is wired only when the
 * configuration names it; never by default.
 *
 * <p>The first key given is the current one (the first one published).</p>
 */
public final class PemInboundKeys implements InboundKeys {

    private static final int MIN_BITS = 2048;

    private final Map<String, RSAPrivateCrtKey> keys = new LinkedHashMap<>();

    /** {@code kid -> PEM text}, the current key first. */
    public PemInboundKeys(Map<String, String> pemByKid) {
        if (pemByKid == null || pemByKid.isEmpty()) {
            throw new IllegalArgumentException("PemInboundKeys needs at least one key.");
        }
        pemByKid.forEach((kid, pem) -> keys.put(kid, parse(kid, pem)));
    }

    /** {@code kid -> PEM file}, the current key first. */
    public static PemInboundKeys fromFiles(Map<String, Path> fileByKid) {
        Map<String, String> pems = new LinkedHashMap<>();
        fileByKid.forEach((kid, file) -> {
            try {
                pems.put(kid, Files.readString(file));
            } catch (IOException e) {
                throw new UncheckedIOException("The inbound key '" + kid + "' could not be read from " + file + ".", e);
            }
        });
        return new PemInboundKeys(pems);
    }

    @Override
    public String publicKeySet() {
        List<String> jwks = new ArrayList<>();
        keys.forEach((kid, key) -> jwks.add(Inbound.publicJwk(kid, publicOf(key))));
        return Inbound.keySet(jwks);
    }

    @Override
    public byte[] unwrap(String kid, byte[] encryptedKey) {
        RSAPrivateCrtKey key = keys.get(kid);
        if (key == null) return null;
        try {
            Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
            rsa.init(Cipher.DECRYPT_MODE, key, Inbound.oaep());
            return rsa.doFinal(encryptedKey);
        } catch (GeneralSecurityException e) {
            throw new InboundTechniqueNotReversibleException("its content key does not unwrap with the key '" + kid + "'");
        }
    }

    private static RSAPublicKey publicOf(RSAPrivateCrtKey key) {
        try {
            return (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAPrivateCrtKey parse(String kid, String pem) {
        if (pem == null || !pem.contains("-----BEGIN PRIVATE KEY-----")) {
            throw new IllegalArgumentException("The inbound key '" + kid
                    + "' is not a PKCS#8 PEM (-----BEGIN PRIVATE KEY-----).");
        }
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        java.security.PrivateKey key;
        try {
            key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(body)));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("The inbound key '" + kid + "' is not an RSA private key.", e);
        }
        if (!(key instanceof RSAPrivateCrtKey crt)) {
            throw new IllegalArgumentException("The inbound key '" + kid + "' does not carry its public part (CRT).");
        }
        if (crt.getModulus().bitLength() < MIN_BITS) {
            throw new IllegalArgumentException("The inbound key '" + kid + "' has " + crt.getModulus().bitLength()
                    + " bits; at least " + MIN_BITS + " are required.");
        }
        return crt;
    }
}
