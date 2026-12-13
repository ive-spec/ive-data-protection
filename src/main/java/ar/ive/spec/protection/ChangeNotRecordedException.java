package ar.ive.spec.protection;

/**
 * A CHANGE THAT COULD NOT BE RECORDED, SO NOTHING OF THE INPUT IS APPLIED.
 *
 * <p>MODERATE and HIGH fields leave a record of who set them; a change
 * without its record is exactly what the record exists to prevent. The
 * backend answers 503 with the condition {@link #condition()}: it is this
 * system's failure, not the caller's, and the caller can retry.</p>
 *
 * <p>The message names the field and never the value.</p>
 */
public class ChangeNotRecordedException extends ProtectionException {

    private static final long serialVersionUID = 1L;

    private final String field;

    public ChangeNotRecordedException(String field, Classification classification, String trustLevel,
                                      Throwable cause) {
        super("The change to `" + field + "` could not be recorded, so the input is not applied.",
                classification, null, trustLevel);
        this.field = field;
        initCause(cause);
    }

    /** The path of the field whose record failed. */
    public String field() {
        return field;
    }

    /** The condition the backend answers with (503). */
    public String condition() {
        return "changeNotRecorded";
    }
}
