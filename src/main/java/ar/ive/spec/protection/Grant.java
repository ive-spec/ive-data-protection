package ar.ive.spec.protection;

import java.util.List;
import java.util.Objects;

/**
 * ONE WAY TO HOLD THE AUTHORITY TO SET A FIELD: the permissions the sender
 * must hold and, optionally, the record role it must have towards the
 * record -- a role someone has towards ONE record (its owner, its attending
 * physician), not a global role.
 *
 * <p>Within a grant, permissions and record role are required TOGETHER;
 * among the grants of a field, ONE is enough. A card is loaded by its
 * holder, or by a branch operator with the permission to set it: two
 * grants. A diagnosis, only by a physician who is also the attending one:
 * one grant with a permission and a record role.</p>
 *
 * <p>A GRANT THAT REQUIRES NOTHING IS REFUSED: no permission and no record
 * role would let anyone in, and an empty answer never grants a write. Only
 * permissions, or only a record role, is a valid grant.</p>
 *
 * <p>The library does not know what a permission or a record role means:
 * the names are the deployment's, and {@link Sender} and
 * {@link RecordRoleResolver} answer for them.</p>
 *
 * @param require    every permission the sender must hold; may be empty
 *                   when a record role is named
 * @param recordRole the record role the sender must hold towards the
 *                   record, or {@code null} when the grant names none
 */
public record Grant(List<String> require, String recordRole) {

    public Grant {
        require = List.copyOf(Objects.requireNonNull(require, "require"));
        if (require.isEmpty() && recordRole == null) {
            throw new IllegalArgumentException(
                    "A grant needs at least one permission or a record role: one that requires nothing lets anyone in.");
        }
    }

    /** A grant by permissions only. */
    public static Grant of(String... require) {
        return new Grant(List.of(require), null);
    }
}
