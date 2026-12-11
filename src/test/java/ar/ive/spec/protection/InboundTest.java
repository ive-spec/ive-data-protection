package ar.ive.spec.protection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

/**
 * THE INBOUND TECHNIQUE asymmetricEncryption, against a JOSE library that is
 * not this one (Nimbus, test scope only): what it encrypts, this reverts;
 * what this encrypts, it decrypts. Otherwise "JWE" would be a format of our
 * own with the standard's name.
 */
class InboundTest {

    private static final KeyPair CURRENT = pair();
    private static final KeyPair PREVIOUS = pair();
    private static final KeyPair STRANGER = pair();

    private static final PemInboundKeys KEYS = keys();

    private static KeyPair pair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String pem(KeyPair pair) {
        return "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
    }

    private static PemInboundKeys keys() {
        Map<String, String> pems = new LinkedHashMap<>();
        pems.put("k2", pem(CURRENT));
        pems.put("k1", pem(PREVIOUS));
        return new PemInboundKeys(pems);
    }

    private static String nimbus(String json, String kid, KeyPair pair, JWEAlgorithm alg, EncryptionMethod enc) throws Exception {
        JWEObject jwe = new JWEObject(new JWEHeader.Builder(alg, enc).keyID(kid).build(), new Payload(json));
        jwe.encrypt(new RSAEncrypter((RSAPublicKey) pair.getPublic()));
        return jwe.serialize();
    }

    @Test
    void whatTheStandardEncryptsIsReverted() throws Exception {
        String jwe = nimbus("\"4111 1111 1111 1111\"", "k2", CURRENT, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        assertEquals("\"4111 1111 1111 1111\"", Inbound.revert(jwe, KEYS));
    }

    @Test
    void aPreviousKeyIsStillAccepted() throws Exception {
        String jwe = nimbus("1234", "k1", PREVIOUS, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        assertEquals("1234", Inbound.revert(jwe, KEYS));
    }

    @Test
    void whatThisEncryptsTheStandardDecrypts() throws Exception {
        String jwe = Inbound.encrypt("{\"cvv\":\"123\"}", "k2", (RSAPublicKey) CURRENT.getPublic());
        JWEObject parsed = JWEObject.parse(jwe);
        assertEquals("k2", parsed.getHeader().getKeyID());
        parsed.decrypt(new RSADecrypter((RSAPrivateKey) CURRENT.getPrivate()));
        assertEquals("{\"cvv\":\"123\"}", parsed.getPayload().toString());
        assertEquals("{\"cvv\":\"123\"}", Inbound.revert(jwe, KEYS));
    }

    @Test
    void thePublishedSetIsAStandardSetForEncryption() throws Exception {
        JWKSet set = JWKSet.parse(KEYS.publicKeySet());
        assertEquals(List.of("k2", "k1"), set.getKeys().stream().map(k -> k.getKeyID()).toList());
        RSAKey current = (RSAKey) set.getKeys().get(0);
        assertEquals(KeyUse.ENCRYPTION, current.getKeyUse());
        assertEquals(false, current.isPrivate());
        assertEquals(((RSAPublicKey) CURRENT.getPublic()).getModulus(), current.toRSAPublicKey().getModulus());
    }

    @Test
    void inClearIsNotReversible() {
        var e = assertThrows(InboundTechniqueNotReversibleException.class, () -> Inbound.revert("4111 1111 1111 1111", KEYS));
        assertEquals("inboundTechniqueNotReversible", e.key());
    }

    @Test
    void anUnknownKeyHasItsOwnCause() throws Exception {
        String jwe = nimbus("1", "k9", STRANGER, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        var e = assertThrows(InboundKeyUnknownException.class, () -> Inbound.revert(jwe, KEYS));
        assertEquals("inboundKeyUnknown", e.key());
        assertEquals("k9", e.kid());
    }

    @Test
    void anotherKeyUnderAKnownKidIsNotReversible() throws Exception {
        String jwe = nimbus("1", "k2", STRANGER, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        var e = assertThrows(InboundTechniqueNotReversibleException.class, () -> Inbound.revert(jwe, KEYS));
        assertEquals("inboundTechniqueNotReversible", e.key());
    }

    @Test
    void otherAlgorithmsAreNotAccepted() throws Exception {
        String sha1 = nimbus("1", "k2", CURRENT, JWEAlgorithm.RSA_OAEP_512, EncryptionMethod.A256GCM);
        assertTrue(assertThrows(InboundTechniqueNotReversibleException.class, () -> Inbound.revert(sha1, KEYS))
                .getMessage().contains("RSA-OAEP-256"));
        String cbc = nimbus("1", "k2", CURRENT, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A128CBC_HS256);
        assertTrue(assertThrows(InboundTechniqueNotReversibleException.class, () -> Inbound.revert(cbc, KEYS))
                .getMessage().contains("A256GCM"));
    }

    @Test
    void aTamperedValueIsNotReversible() throws Exception {
        String jwe = nimbus("\"4111\"", "k2", CURRENT, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        String[] parts = jwe.split("\\.");
        char last = parts[3].charAt(0);
        parts[3] = (last == 'A' ? 'B' : 'A') + parts[3].substring(1);
        String tampered = String.join(".", parts);
        assertInstanceOf(InboundTechniqueNotReversibleException.class,
                assertThrows(RuntimeException.class, () -> Inbound.revert(tampered, KEYS)));
    }

    @Test
    void aShortKeyIsRefused() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        var e = assertThrows(IllegalArgumentException.class, () -> new PemInboundKeys(Map.of("weak", pem(generator.generateKeyPair()))));
        assertTrue(e.getMessage().contains("2048"));
    }
}
