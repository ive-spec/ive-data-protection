package ar.ive.spec.protection;

import java.util.Set;

/**
 * WHO HOLDS A RECORD ROLE TOWARDS A RECORD: its owner, its attending
 * physician, its account officer. A role someone has towards ONE record,
 * not a global role.
 *
 * <p>The record role is part of what the datum is, so the View declares it
 * and the generated code implements this per View: a property of the
 * record, a path inside it, or a lookup the service does. The library only
 * intersects the answer with {@link Sender#identities(String)}.</p>
 *
 * <p>{@code current} is THE STORED RECORD, mapped to the input type -- never
 * the input: an input cannot grant itself a record role by naming its
 * sender as the owner.</p>
 */
@FunctionalInterface
public interface RecordRoleResolver {

    /**
     * The identities that hold {@code recordRole} towards {@code current}.
     * Empty when nobody does or it cannot be resolved: while a record role
     * cannot be resolved, nobody holds it. Null is read as empty.
     */
    Set<String> holders(String recordRole, Object current);

    /** Nobody holds any record role: what a View that declares none gets. */
    RecordRoleResolver NONE = (recordRole, current) -> Set.of();
}
