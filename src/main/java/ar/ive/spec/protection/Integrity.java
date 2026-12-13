package ar.ive.spec.protection;

/**
 * HOW MUCH HARM THE DATUM DOES IF SOMEONE WHO SHOULD NOT CHANGES IT. The
 * order IS the scale.
 *
 * <p>The other axis of NIST FIPS 199 -- {@link Sensitivity} is the
 * confidentiality one -- and what Biba's integrity model orders: nobody
 * writes a datum whose integrity is above their own level. It decides what
 * AUTHORITY it takes to SET the datum ({@link AcceptedInput#filter}), never
 * what is shown: LOW asks only for the functional authorization, MODERATE
 * also leaves a record, HIGH also needs a {@link Grant}.</p>
 */
public enum Integrity {
    LOW,
    MODERATE,
    HIGH
}
