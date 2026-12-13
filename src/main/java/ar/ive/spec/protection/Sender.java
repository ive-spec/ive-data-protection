package ar.ive.spec.protection;

import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * WHO SENDS AN INPUT, as far as deciding what it may set needs to know.
 *
 * <p>The SUBJECT is in whose name it is done and the ACTOR who does it
 * materially (an interface that loads a card on behalf of its holder): both
 * go to the {@link ChangeRecord}, and record roles are compared with the
 * subject's identities, never with the actor's.</p>
 *
 * <p>The TRUST LEVEL NO LONGER DECIDES WHAT COMES IN. It is here only to know
 * the form this sender received of a value (what {@link ProtectedOutput}
 * gave it), so that a value returned in that form is not read as a new
 * one.</p>
 *
 * @param subject    in whose name; {@code null} when there is none (a service
 *                   credential has no owner)
 * @param actor      who does it materially; may be {@code null}
 * @param trustLevel the level the output resolved for this sender;
 *                   {@code null} is the unknown caller
 * @param holds      whether the sender holds a permission, by its real name
 * @param identities per record role, the values of the caller claim the
 *                   deployment declared for it
 */
public record Sender(String subject, String actor, String trustLevel,
                     Predicate<String> holds, Map<String, Set<String>> identities) {

    public Sender {
        // A sender built without saying what it holds holds NOTHING: a
        // missing answer never grants a write.
        holds = holds == null ? permission -> false : holds;
        identities = identities == null ? Map.of() : Map.copyOf(identities);
    }

    /** A sender whose permissions are a known set. */
    public static Sender of(String subject, String actor, String trustLevel,
                            Set<String> permissions, Map<String, Set<String>> identities) {
        Set<String> held = permissions == null ? Set.of() : Set.copyOf(permissions);
        return new Sender(subject, actor, trustLevel, held::contains, identities);
    }

    /** Whether the sender holds this permission. */
    public boolean holds(String permission) {
        return permission != null && holds.test(permission);
    }

    /**
     * The sender's identities for a record role, never null: a record role the
     * deployment did not map to a caller claim is held by nobody.
     */
    public Set<String> identities(String recordRole) {
        Set<String> found = identities.get(recordRole);
        return found == null ? Set.of() : found;
    }
}
