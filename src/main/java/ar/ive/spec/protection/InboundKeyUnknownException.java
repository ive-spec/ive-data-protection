package ar.ive.spec.protection;

/**
 * THE VALUE NAMES A KEY THIS SYSTEM DOES NOT HAVE: the sender holds a key
 * set that has rotated. Its own cause, because the sender can fix it alone:
 * fetch the key set again and encrypt with the current key.
 */
public class InboundKeyUnknownException extends InboundTechniqueNotReversibleException {

    private static final long serialVersionUID = 1L;

    private final String kid;

    public InboundKeyUnknownException(String kid) {
        super("it was encrypted with the key '" + kid + "', which this system does not have; "
                + "fetch the key set again and encrypt with its current key");
        this.kid = kid;
    }

    /** The key the value named. */
    public String kid() {
        return kid;
    }

    @Override
    public String key() {
        return "inboundKeyUnknown";
    }
}
