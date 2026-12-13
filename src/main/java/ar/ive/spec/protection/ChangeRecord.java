package ar.ive.spec.protection;

import java.time.Instant;
import java.util.Objects;

/**
 * WHAT HAPPENED TO ONE FIELD OF ONE INPUT -- NEVER THE VALUE.
 *
 * <p>Written for every MODERATE or HIGH field that came with a change: who
 * set it, on whose behalf, when, in which Intent, and whether it was
 * applied. The value is left out on purpose: the record is read by people
 * who must not see what it protects, and a log of changes that carries the
 * values is one more copy of the data to protect.</p>
 *
 * @param field    the path of the field, steps joined by dots
 * @param intent   the Intent that received it
 * @param subject  in whose name; may be null
 * @param actor    who did it materially; may be null
 * @param at       when it was decided
 * @param accepted true if applied, false if it was taken out of the input
 */
public record ChangeRecord(String field, String intent, String subject, String actor,
                           Instant at, boolean accepted) {

    public ChangeRecord {
        Objects.requireNonNull(field, "field");
        Objects.requireNonNull(intent, "intent");
        Objects.requireNonNull(at, "at");
    }
}
