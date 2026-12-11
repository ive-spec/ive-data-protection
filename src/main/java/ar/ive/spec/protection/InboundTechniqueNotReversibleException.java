package ar.ive.spec.protection;

/**
 * A VALUE THAT DOES NOT REVERT WITH THE DECLARED INBOUND TECHNIQUE: invalid
 * input, the same as a value of the wrong type. It arrived in clear, broken,
 * with other algorithms, or encrypted with a key this system does not hold.
 *
 * <p>The sender had the authority and got the form wrong, so it is the
 * sender's to fix: the generated code answers it as invalid input naming the
 * property, with the key {@link #key()}.</p>
 *
 * <p>Not a {@link ProtectionException} on purpose: those are failures of
 * this system (a table, a deployment) and must not be caught together with
 * a mistake of whoever called.</p>
 */
public class InboundTechniqueNotReversibleException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public InboundTechniqueNotReversibleException(String reason) {
        super("The value does not revert with its inbound technique (asymmetricEncryption): " + reason + ".");
    }

    /** The key of the invalid-input cause. */
    public String key() {
        return "inboundTechniqueNotReversible";
    }
}
