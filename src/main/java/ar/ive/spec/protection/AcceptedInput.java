package ar.ive.spec.protection;

import java.beans.IntrospectionException;
import java.beans.Introspector;
import java.beans.PropertyDescriptor;
import java.lang.reflect.InvocationTargetException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * TAKES OUT OF AN INPUT WHAT ITS SENDER HAS NO AUTHORITY TO SET, AND RECORDS
 * WHAT IT SET.
 *
 * <p>The input is what the framework built from the request: a bean with
 * getters and setters (a View), or plain maps and lists. Each
 * {@link GuardedField} says where a classified value is. It goes RIGHT
 * AFTER THE INPUT IS VALIDATED and before the service logic: the contract
 * is checked on what came, and the service only sees what it may use. The
 * mirror of {@link ProtectedOutput}, which goes right before answering.</p>
 *
 * <h2>The rule, per field, in this order</h2>
 * <ol>
 *   <li>Integrity null or LOW: not touched, not recorded. Null is not LOW
 *       -- the class was not evaluated -- but neither asks for more than
 *       the functional authorization the caller already passed.</li>
 *   <li>Not present: nothing to do. A key present with null IS a value
 *       ("make it empty").</li>
 *   <li>NO CHANGE (only with a current record): the value equals the stored
 *       one, or equals the form THIS sender receives of it when that form
 *       has no way back. Taken out -- it "did not come", so the stored value
 *       is kept --, not recorded, no grant needed: a screen that shows the
 *       card masked and sends the whole record back after fixing a phone
 *       is not setting the card.</li>
 *   <li>MODERATE: accepted and recorded.</li>
 *   <li>HIGH: accepted if one of its grants holds; recorded either way, and
 *       taken out when not accepted.</li>
 * </ol>
 *
 * <p>WHAT IS NOT ACCEPTED IS REMOVED, as if it had not come -- not
 * rejected. The contract says the field exists and publishes its
 * integrity; whether this sender may set it is decided here. In a map the
 * key goes away; in a bean the property becomes null and, when the bean
 * keeps what arrived ({@code arrived()}), it is forgotten there too --
 * otherwise an Update would read it as "came null" and empty the stored
 * value.</p>
 *
 * <p>IF A RECORD CANNOT BE WRITTEN, NOTHING IS APPLIED. Every decision is
 * taken first, every record written next, and only then is the input
 * touched: a failing recorder leaves the input as it came and throws
 * {@link ChangeNotRecordedException}, so the service never runs.</p>
 *
 * <p>IT CHANGES THE INPUT IN PLACE: it is the object the framework built
 * for this request, and nobody else holds it. Same rule as the Python and
 * TypeScript libraries, which work on a copy instead (and return the same
 * object when nothing is removed).</p>
 */
public final class AcceptedInput {

    /**
     * The record role a creator holds by creating. In a Create the generated
     * code sets the owner from the caller, so whoever has an owner identity
     * IS the owner of what it creates; nothing else can be held with a
     * record that does not exist yet.
     */
    private static final String OWNER = "owner";

    /**
     * The forms a sender cannot turn back into the value. Only these count
     * as "returned in the form it went out": with FULL the sender has the
     * value and an equal one is caught by plain equality, and a TOKENIZED
     * value is reversible -- sending a token is sending the value.
     */
    private static final Set<Technique> NO_WAY_BACK = EnumSet.of(
            Technique.MASKED, Technique.HASHED, Technique.REDACTED, Technique.OMITTED, Technique.GENERALIZED);

    /** Marks "there is no current counterpart", so it is not read as a null value. */
    private static final Object NONE = new Object();

    private AcceptedInput() {
    }

    /**
     * Applies the rule to {@code input} and returns it.
     *
     * @param input      what came, after validation. Changed in place.
     * @param current    the stored record mapped to the input type
     *                   (Update/Replace), or {@code null} in a Create
     * @param fields     where the guarded values are, with their grants
     * @param protection the organization's {@link DataProtection}: it says
     *                   in which form this sender received each value
     * @param sender     who sends it
     * @param intent     the Intent that receives it, for the record
     * @param recordRoles who holds each record role towards {@code current};
     *                   {@code null} is {@link RecordRoleResolver#NONE}:
     *                   nobody holds any
     * @param recorder   where the records go
     * @throws ChangeNotRecordedException if a record could not be written;
     *                                    the input is then left untouched
     */
    public static <T> T filter(T input, Object current, List<GuardedField> fields,
                               DataProtection protection, Sender sender, String intent,
                               RecordRoleResolver recordRoles, ChangeRecorder recorder) {
        if (input == null || fields == null || fields.isEmpty()) {
            return input;
        }
        Objects.requireNonNull(protection, "protection");
        Objects.requireNonNull(sender, "sender");
        Objects.requireNonNull(intent, "intent");
        Objects.requireNonNull(recorder, "recorder");
        RecordRoleResolver resolver = recordRoles == null ? RecordRoleResolver.NONE : recordRoles;
        Instant at = Instant.now();

        List<Slot> removals = new ArrayList<>();
        List<Pending> records = new ArrayList<>();
        for (GuardedField field : fields) {
            Integrity integrity = field.classification().integrity();
            if (integrity == null || integrity == Integrity.LOW) {
                continue;
            }
            List<Slot> came = new ArrayList<>();
            collect(input, current, current != null, field.path(), 0, came);
            List<Slot> changed = new ArrayList<>();
            for (Slot slot : came) {
                if (current != null && unchanged(slot, field.classification(), protection, sender.trustLevel())) {
                    removals.add(slot);
                } else {
                    changed.add(slot);
                }
            }
            if (changed.isEmpty()) {
                continue;
            }
            // The decision is per field, not per value: grants and record roles
            // are about the sender and the record, never about an element.
            boolean accepted = integrity == Integrity.MODERATE || granted(field, sender, current, resolver);
            if (!accepted) {
                removals.addAll(changed);
            }
            records.add(new Pending(field, new ChangeRecord(String.join(".", field.path()), intent,
                    sender.subject(), sender.actor(), at, accepted)));
        }

        // A bean property that cannot be emptied must fail BEFORE anything is
        // recorded: a record of a removal that did not happen would lie.
        for (Slot slot : removals) {
            slot.checkRemovable();
        }
        for (Pending pending : records) {
            try {
                recorder.record(pending.record());
            } catch (Exception e) {
                throw new ChangeNotRecordedException(pending.record().field(),
                        pending.field().classification(), sender.trustLevel(), e);
            }
        }
        for (Slot slot : removals) {
            slot.remove();
        }
        return input;
    }

    /** A record waiting to be written, with the field it is about. */
    private record Pending(GuardedField field, ChangeRecord record) {
    }

    /**
     * One place a guarded value came in: its container and name, what came,
     * and the current value at the same place ({@link #NONE} when there is
     * none). {@code whole} marks a path whose last step is a list.
     */
    private record Slot(Object container, String name, Object value, Object current, boolean whole) {

        void checkRemovable() {
            if (!(container instanceof Map<?, ?>)) {
                PropertyDescriptor property = property(container, name);
                if (property == null || property.getWriteMethod() == null) {
                    // A read-only property (a record component) cannot be
                    // emptied in place: saying so beats leaving the value in
                    // without a word.
                    throw new IllegalStateException("Cannot empty `" + name + "` of "
                            + container.getClass().getName() + ": it has no setter.");
                }
            }
        }

        @SuppressWarnings("unchecked")
        void remove() {
            if (container instanceof Map<?, ?> map) {
                ((Map<String, Object>) map).remove(name);
                return;
            }
            write(container, property(container, name), null);
            Set<String> arrived = arrivedOf(container);
            if (arrived != null) {
                arrived.remove(name);
            }
        }
    }

    /**
     * Every place the path names that is PRESENT in the input, paired with
     * the current value at the same place. Lists go positionally: element i
     * of the input against element i of the current record, and an index the
     * current record does not have has no counterpart.
     */
    private static void collect(Object node, Object currentNode, boolean hasCurrent,
                                List<String> path, int at, List<Slot> out) {
        if (node == null || at >= path.size()) {
            return;
        }
        String step = path.get(at);
        boolean isList = step.endsWith("[]");
        String name = isList ? step.substring(0, step.length() - 2) : step;
        boolean last = at == path.size() - 1;

        Object child;
        Object currentChild;
        if (name.isEmpty()) {
            // The input itself (a list as the body): there is no container
            // to take it out of, so only a list step can go on from here.
            if (last && !isList) {
                return;
            }
            child = node;
            currentChild = hasCurrent ? currentNode : null;
        } else {
            if (!present(node, name)) {
                return;
            }
            child = valueOf(node, name);
            currentChild = hasCurrent ? valueOf(currentNode, name) : null;
        }

        if (last) {
            if (name.isEmpty()) {
                return;
            }
            out.add(new Slot(node, name, child, hasCurrent ? currentChild : NONE, isList));
            return;
        }
        if (isList) {
            if (!(child instanceof List<?> list)) {
                return;
            }
            List<?> currentList = hasCurrent && currentChild instanceof List<?> l ? l : null;
            for (int i = 0; i < list.size(); i++) {
                boolean has = currentList != null && i < currentList.size();
                collect(list.get(i), has ? currentList.get(i) : null, has, path, at + 1, out);
            }
            return;
        }
        collect(child, currentChild, hasCurrent, path, at + 1, out);
    }

    /**
     * Whether the value did not change: equal to the stored one, or equal to
     * the form this sender received of it. A whole list is unchanged only
     * when every element is, position by position, and none was added or
     * removed.
     */
    private static boolean unchanged(Slot slot, Classification classification,
                                     DataProtection protection, String trustLevel) {
        if (slot.current() == NONE) {
            return false;
        }
        if (Objects.deepEquals(slot.value(), slot.current())) {
            return true;
        }
        if (slot.whole()) {
            if (!(slot.value() instanceof List<?> came) || !(slot.current() instanceof List<?> stored)
                    || came.size() != stored.size()) {
                return false;
            }
            for (int i = 0; i < came.size(); i++) {
                if (!sameOrSameForm(came.get(i), stored.get(i), classification, protection, trustLevel)) {
                    return false;
                }
            }
            return true;
        }
        return sameOrSameForm(slot.value(), slot.current(), classification, protection, trustLevel);
    }

    private static boolean sameOrSameForm(Object came, Object stored, Classification classification,
                                          DataProtection protection, String trustLevel) {
        if (Objects.deepEquals(came, stored)) {
            return true;
        }
        try {
            TechniqueSpec form = protection.formFor(classification, trustLevel);
            if (!NO_WAY_BACK.contains(form.technique())) {
                return false;
            }
            Object shown = protection.toRecipient(stored, came == null ? Object.class : came.getClass(),
                    classification, trustLevel);
            return Objects.deepEquals(came, shown);
        } catch (ProtectionException e) {
            // The output would have refused this sender the same way (an
            // undeclared level, a table that does not answer, a technique
            // with no implementation), so it never received a form to send
            // back: what came is a value, and goes through authority. Never
            // propagated from here: a form that cannot be computed is not a
            // reason to refuse the whole input.
            return false;
        }
    }

    /** Whether one of the field's grants holds. No grants: nobody. */
    private static boolean granted(GuardedField field, Sender sender, Object current, RecordRoleResolver resolver) {
        for (Grant grant : field.grants()) {
            if (holdsAll(grant, sender) && (grant.recordRole() == null
                    || holdsRecordRole(grant.recordRole(), sender, current, resolver))) {
                return true;
            }
        }
        return false;
    }

    private static boolean holdsAll(Grant grant, Sender sender) {
        for (String permission : grant.require()) {
            if (!sender.holds(permission)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether the sender's identities for the record role meet its holders.
     * In a Create there is no record: only the owner role can be held, by
     * whoever has an owner identity, because the creator is the owner.
     */
    private static boolean holdsRecordRole(String recordRole, Sender sender, Object current,
                                           RecordRoleResolver resolver) {
        Set<String> mine = sender.identities(recordRole);
        if (mine.isEmpty()) {
            return false;
        }
        if (current == null) {
            return OWNER.equals(recordRole);
        }
        Set<String> holders = resolver.holders(recordRole, current);
        if (holders == null) {
            return false;
        }
        for (String identity : mine) {
            if (holders.contains(identity)) {
                return true;
            }
        }
        return false;
    }

    /** Whether the input carries the property: a key, or what the bean says arrived. */
    private static boolean present(Object node, String name) {
        if (node instanceof Map<?, ?> map) {
            return map.containsKey(name);
        }
        PropertyDescriptor property = property(node, name);
        if (property == null || property.getReadMethod() == null) {
            return false;
        }
        Set<String> arrived = arrivedOf(node);
        return arrived != null ? arrived.contains(name) : read(node, property) != null;
    }

    /** The value at a property, or null when the node does not have it. */
    private static Object valueOf(Object node, String name) {
        if (node == null) {
            return null;
        }
        if (node instanceof Map<?, ?> map) {
            return map.get(name);
        }
        PropertyDescriptor property = property(node, name);
        return property == null || property.getReadMethod() == null ? null : read(node, property);
    }

    /**
     * What a bean says arrived, or null when it does not keep track. A bean
     * that does exposes {@code Set<String> arrived()} -- the properties the
     * message carried, by bean name, null ones included -- so that "absent"
     * and "null" are not the same value. Asked by name, like a getter: this
     * library does not know the classes it walks.
     */
    @SuppressWarnings("unchecked")
    private static Set<String> arrivedOf(Object bean) {
        try {
            Object found = bean.getClass().getMethod("arrived").invoke(bean);
            return found instanceof Set<?> set ? (Set<String>) set : null;
        } catch (NoSuchMethodException none) {
            return null;
        } catch (IllegalAccessException | InvocationTargetException e) {
            throw new IllegalStateException("Cannot read what arrived in " + bean.getClass().getName(), e);
        }
    }

    private static PropertyDescriptor property(Object bean, String name) {
        try {
            for (PropertyDescriptor d : Introspector.getBeanInfo(bean.getClass()).getPropertyDescriptors()) {
                if (d.getName().equals(name)) {
                    return d;
                }
            }
            return null;
        } catch (IntrospectionException e) {
            throw new IllegalStateException("Cannot read the properties of " + bean.getClass().getName(), e);
        }
    }

    private static Object read(Object bean, PropertyDescriptor property) {
        try {
            return property.getReadMethod().invoke(bean);
        } catch (IllegalAccessException | InvocationTargetException e) {
            throw new IllegalStateException("Cannot read " + property.getName() + " of " + bean.getClass().getName(), e);
        }
    }

    private static void write(Object bean, PropertyDescriptor property, Object value) {
        try {
            property.getWriteMethod().invoke(bean, value);
        } catch (IllegalAccessException | InvocationTargetException e) {
            throw new IllegalStateException("Cannot write " + property.getName() + " of " + bean.getClass().getName(), e);
        }
    }
}
