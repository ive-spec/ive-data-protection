package ar.ive.spec.protection;

/**
 * THE KEYS A DATUM COMES BACK ENCRYPTED WITH ({@code inboundTechnique:
 * asymmetricEncryption}). Each organization implements it against its key
 * manager.
 *
 * <p>It never hands out a private key: it UNWRAPS the content key the sender
 * encrypted for it. With a key manager (a KMS, an HSM) the private key does
 * not leave it, and that is the point. This library does the rest of the
 * JWE ({@link Inbound}).</p>
 *
 * <p>Without an implementation, a system whose specification asks for
 * {@code asymmetricEncryption} does not start: a missing key is never read
 * as "take it in clear". To try it locally there is {@link PemInboundKeys},
 * which is wired only by explicit configuration.</p>
 */
public interface InboundKeys {

    /**
     * The JWK Set (RFC 7517) published for senders: public keys only, with
     * {@code "use": "enc"}. The FIRST key is the current one; the rest are
     * still accepted while senders move to it.
     */
    String publicKeySet();

    /**
     * The content key the sender encrypted with the public key {@code kid}
     * (RSA-OAEP-256).
     *
     * @return {@code null} when this system has no key {@code kid}: the
     *         sender holds a key set that has rotated
     * @throws InboundTechniqueNotReversibleException when the key exists and
     *         {@code encryptedKey} cannot be unwrapped with it. Anything else
     *         thrown is an infrastructure failure, not the sender's.
     */
    byte[] unwrap(String kid, byte[] encryptedKey);
}
