package ar.ive.spec.protection;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * WHAT COMES IN: the rule per guarded field (datos-sensibles.md, section 9),
 * step by step, and the walker that takes out what the sender may not set.
 *
 * <p>The same cases as the Python and TypeScript suites.</p>
 */
class AcceptedInputTest {

    private static final Classification ESTADO =
            new Classification(List.of("businessState"), Sensitivity.PUBLIC, List.of(), Integrity.HIGH);
    private static final Classification NOTA =
            new Classification(List.of("internalNote"), Sensitivity.INTERNAL, List.of(), Integrity.MODERATE);
    private static final Classification APODO =
            new Classification(List.of("nickname"), Sensitivity.PUBLIC, List.of(), Integrity.LOW);
    private static final Classification TARJETA =
            new Classification(List.of("cardNumber"), Sensitivity.RESTRICTED, List.of(), Integrity.HIGH);
    private static final Classification SIN_EVALUAR = Classification.of("whatever", Sensitivity.RESTRICTED);
    private static final List<TrustLevel> NIVELES = List.of(
            new TrustLevel("externo", 1), new TrustLevel("socio", 2), new TrustLevel("interno", 3));

    /** "socio" sees the card masked, "interno" whole. */
    private static final DataProtection PROTECTION = DataProtection.with(PrecedenceTable.builder()
                    .forClass("cardNumber", "socio", TechniqueSpec.of(Technique.MASKED))
                    .forClass("cardNumber", "interno", TechniqueSpec.of(Technique.FULL))
                    .build())
            .withoutEncryptionAtRest().trustLevels(NIVELES).build();

    private static final String SET_ESTADO = "claims.estado:set";

    /** The owner of a stored record is its "owner" key. */
    private static final RecordRoleResolver OWNERS = (recordRole, current) ->
            "owner".equals(recordRole) && current instanceof Map<?, ?> m && m.get("owner") != null
                    ? Set.of((String) m.get("owner")) : Set.of();

    private final List<ChangeRecord> records = new ArrayList<>();

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static List<Object> list(Object... items) {
        return new ArrayList<>(Arrays.asList(items));
    }

    private static GuardedField field(Classification classification, List<Grant> grants, String... path) {
        return new GuardedField(List.of(path), classification, grants);
    }

    private static Sender sender(String trustLevel, Set<String> permissions, Map<String, Set<String>> identities) {
        return Sender.of("ana", "web-ui", trustLevel, permissions, identities);
    }

    private static Sender plain() {
        return sender("socio", Set.of(), Map.of());
    }

    private <T> T filter(T input, Object current, Sender sender, GuardedField... fields) {
        return AcceptedInput.filter(input, current, List.of(fields), PROTECTION, sender, "UpdateClaim",
                OWNERS, records::add);
    }

    // -- 0. integrity null or LOW ------------------------------------------

    @Test
    void lowAndUnevaluatedAreNotTouchedNorRecorded() {
        Map<String, Object> body = map("apodo", "Pepa", "libre", "x");
        filter(body, map("apodo", "Pepe", "libre", "y"), plain(),
                field(APODO, List.of(), "apodo"), field(SIN_EVALUAR, List.of(), "libre"));
        assertEquals(map("apodo", "Pepa", "libre", "x"), body);
        assertEquals(List.of(), records);
    }

    // -- 1. not present / null -------------------------------------------

    @Test
    void whatDidNotComeIsNothingToDo() {
        Map<String, Object> body = map("texto", "sin luz");
        filter(body, null, plain(), field(ESTADO, List.of(), "estado"), field(NOTA, List.of(), "nota"));
        assertEquals(map("texto", "sin luz"), body);
        assertEquals(List.of(), records);
    }

    @Test
    void aNullThatCameIsAValue() {
        Map<String, Object> body = map("estado", null);
        filter(body, map("estado", "abierto"), plain(), field(ESTADO, List.of(), "estado"));
        assertEquals(map(), body);
        assertEquals(1, records.size());
        assertFalse(records.get(0).accepted());
    }

    // -- 2. no change ----------------------------------------------------

    @Test
    void aValueEqualToTheStoredOneIsNotAChange() {
        Map<String, Object> body = map("estado", "abierto", "nota", "n", "texto", "nuevo");
        filter(body, map("estado", "abierto", "nota", "n", "texto", "viejo"), plain(),
                field(ESTADO, List.of(), "estado"), field(NOTA, List.of(), "nota"));
        // Taken out: it "did not come", so the stored value is kept.
        assertEquals(map("texto", "nuevo"), body);
        assertEquals(List.of(), records);
    }

    @Test
    void theFormThisSenderReceivesIsNotAChange() {
        String real = "4111111111111111";
        Object masked = PROTECTION.toRecipient(real, String.class, TARJETA, "socio");
        assertNotEquals(real, masked);

        Map<String, Object> body = map("tarjeta", masked, "telefono", "555");
        filter(body, map("tarjeta", real), plain(), field(TARJETA, List.of(), "tarjeta"));
        assertEquals(map("telefono", "555"), body);
        assertEquals(List.of(), records);
    }

    @Test
    void theFormAnotherSenderReceivesIsAValue() {
        String real = "4111111111111111";
        Object masked = PROTECTION.toRecipient(real, String.class, TARJETA, "socio");
        // "interno" receives the card whole: the mask is a new value from it.
        Map<String, Object> body = map("tarjeta", masked);
        filter(body, map("tarjeta", real), sender("interno", Set.of(), Map.of()), field(TARJETA, List.of(), "tarjeta"));
        assertEquals(map(), body);
        assertEquals(1, records.size());
        assertFalse(records.get(0).accepted());
    }

    @Test
    void onCreateNothingIsUnchanged() {
        Map<String, Object> body = map("nota", "n");
        filter(body, null, plain(), field(NOTA, List.of(), "nota"));
        assertEquals(map("nota", "n"), body);
        assertEquals(1, records.size());
        assertTrue(records.get(0).accepted());
    }

    @Test
    void listsAreComparedPositionally() {
        Map<String, Object> body = map("items", list(map("nota", "a"), map("nota", "b")));
        filter(body, map("items", list(map("nota", "a"))), plain(), field(NOTA, List.of(), "items[]", "nota"));
        // Element 0 did not change and goes; element 1 has no current
        // counterpart: a change, accepted. One record for the field.
        assertEquals(map("items", List.of(map(), map("nota", "b"))), body);
        assertEquals(1, records.size());
        assertEquals("items[].nota", records.get(0).field());
        assertTrue(records.get(0).accepted());
    }

    @Test
    void aWholeListIsUnchangedOnlyIfEveryPositionIs() {
        GuardedField tags = field(ESTADO, List.of(), "tags[]");
        Map<String, Object> same = map("tags", list("a", "b"));
        filter(same, map("tags", list("a", "b")), plain(), tags);
        assertEquals(map(), same);
        assertEquals(List.of(), records);

        for (List<Object> other : List.of(list("a", "b", "c"), list("a"), list("b", "a"))) {
            records.clear();
            Map<String, Object> body = map("tags", other);
            filter(body, map("tags", list("a", "b")), plain(), tags);
            assertEquals(map(), body, other.toString());
            assertEquals(1, records.size(), other.toString());
            assertFalse(records.get(0).accepted());
        }
    }

    // -- 3. MODERATE -----------------------------------------------------

    @Test
    void moderateIsAcceptedAndRecordedWithWhoAndWhere() {
        Map<String, Object> body = map("nota", "nueva");
        filter(body, map("nota", "vieja"), plain(), field(NOTA, List.of(), "nota"));
        assertEquals(map("nota", "nueva"), body);
        ChangeRecord r = records.get(0);
        assertEquals("nota", r.field());
        assertEquals("UpdateClaim", r.intent());
        assertEquals("ana", r.subject());
        assertEquals("web-ui", r.actor());
        assertNotNull(r.at());
        assertTrue(r.accepted());
    }

    // -- 4. HIGH ---------------------------------------------------------

    @Test
    void highIsAcceptedOnlyWithAGrant() {
        GuardedField estado = field(ESTADO, List.of(Grant.of(SET_ESTADO)), "estado");
        Map<String, Object> body = map("estado", "cerrado");
        filter(body, map("estado", "abierto"), sender("socio", Set.of(SET_ESTADO), Map.of()), estado);
        assertEquals(map("estado", "cerrado"), body);
        assertTrue(records.get(0).accepted());

        records.clear();
        Map<String, Object> denied = map("estado", "cerrado");
        filter(denied, map("estado", "abierto"), plain(), estado);
        assertEquals(map(), denied);
        assertFalse(records.get(0).accepted());
    }

    @Test
    void withinAGrantPermissionAndRecordRoleGoTogether() {
        GuardedField estado = field(ESTADO, List.of(new Grant(List.of(SET_ESTADO), "owner")), "estado");
        Map<String, Set<String>> asAna = Map.of("owner", Set.of("ana"));
        Map<String, Object> stored = map("owner", "ana", "estado", "abierto");

        Map<String, Object> onlyPermission = map("estado", "cerrado");
        filter(onlyPermission, map("owner", "bob", "estado", "abierto"), sender("socio", Set.of(SET_ESTADO), asAna), estado);
        assertEquals(map(), onlyPermission);

        Map<String, Object> onlyRecordRole = map("estado", "cerrado");
        filter(onlyRecordRole, stored, sender("socio", Set.of(), asAna), estado);
        assertEquals(map(), onlyRecordRole);

        Map<String, Object> both = map("estado", "cerrado");
        filter(both, stored, sender("socio", Set.of(SET_ESTADO), asAna), estado);
        assertEquals(map("estado", "cerrado"), both);
        assertEquals(List.of(false, false, true), records.stream().map(ChangeRecord::accepted).toList());
    }

    @Test
    void oneOfSeveralGrantsIsEnough() {
        GuardedField tarjeta = field(TARJETA, List.of(new Grant(List.of(), "owner"), Grant.of("cards.number:set")),
                "tarjeta");
        Map<String, Object> stored = map("owner", "bob", "tarjeta", "4111111111111111");
        Map<String, Object> byOperator = map("tarjeta", "5500000000000004");
        filter(byOperator, stored, sender("socio", Set.of("cards.number:set"), Map.of()), tarjeta);
        assertEquals(map("tarjeta", "5500000000000004"), byOperator);

        Map<String, Object> byHolder = map("tarjeta", "5500000000000004");
        filter(byHolder, stored, Sender.of("bob", null, "socio", Set.of(), Map.of("owner", Set.of("bob"))), tarjeta);
        assertEquals(map("tarjeta", "5500000000000004"), byHolder);
        assertTrue(records.stream().allMatch(ChangeRecord::accepted));
    }

    @Test
    void theRecordRoleIsResolvedOnTheStoredRecordNeverOnTheInput() {
        GuardedField estado = field(ESTADO, List.of(new Grant(List.of(), "owner")), "estado");
        // The input names its sender as the owner; the stored record says bob.
        Map<String, Object> body = map("owner", "ana", "estado", "cerrado");
        filter(body, map("owner", "bob", "estado", "abierto"),
                sender("socio", Set.of(), Map.of("owner", Set.of("ana"))), estado);
        assertEquals(map("owner", "ana"), body);
        assertFalse(records.get(0).accepted());
    }

    @Test
    void aHighFieldWithNoGrantsIsSetByNobody() {
        GuardedField estado = field(ESTADO, List.of(), "estado");
        Map<String, Object> body = map("estado", "cerrado");
        filter(body, null, new Sender("ana", null, "interno", permission -> true, Map.of("owner", Set.of("ana"))), estado);
        assertEquals(map(), body);
        assertFalse(records.get(0).accepted());
    }

    @Test
    void onCreateTheOwnerIsWhoeverHasAnOwnerIdentity() {
        RecordRoleResolver neverAsked = (recordRole, current) -> {
            throw new AssertionError("a Create has no record to resolve a record role on");
        };
        GuardedField byOwner = field(TARJETA, List.of(new Grant(List.of(), "owner")), "tarjeta");
        GuardedField byAttending = field(TARJETA, List.of(new Grant(List.of(), "attending")), "tarjeta");
        Map<String, Set<String>> ids = Map.of("owner", Set.of("ana"), "attending", Set.of("ana"));

        Map<String, Object> owner = map("tarjeta", "4111111111111111");
        AcceptedInput.filter(owner, null, List.of(byOwner), PROTECTION, sender("socio", Set.of(), ids),
                "CreateCard", neverAsked, records::add);
        assertEquals(map("tarjeta", "4111111111111111"), owner);

        Map<String, Object> service = map("tarjeta", "4111111111111111");
        AcceptedInput.filter(service, null, List.of(byOwner), PROTECTION, sender("socio", Set.of(), Map.of()),
                "CreateCard", neverAsked, records::add);
        assertEquals(map(), service);

        Map<String, Object> attending = map("tarjeta", "4111111111111111");
        AcceptedInput.filter(attending, null, List.of(byAttending), PROTECTION, sender("socio", Set.of(), ids),
                "CreateCard", neverAsked, records::add);
        assertEquals(map(), attending);
        assertEquals(List.of(true, false, false), records.stream().map(ChangeRecord::accepted).toList());
    }

    @Test
    void aGrantThatRequiresNothingIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> new Grant(List.of(), null));
        assertThrows(IllegalArgumentException.class, Grant::of);
        assertEquals("owner", new Grant(List.of(), "owner").recordRole());
        assertEquals(List.of(SET_ESTADO), Grant.of(SET_ESTADO).require());
    }

    @Test
    void aFormThatCannotBeComputedIsNotTheFormReceived() {
        String real = "4111111111111111";
        Object masked = PROTECTION.toRecipient(real, String.class, TARJETA, "socio");
        // A level nobody declared: the output would refuse it, so it never
        // received the mask. Not propagated: the value is a change.
        Map<String, Object> unknownLevel = map("tarjeta", masked);
        filter(unknownLevel, map("tarjeta", real), sender("extreno", Set.of(), Map.of()),
                field(TARJETA, List.of(), "tarjeta"));
        assertEquals(map(), unknownLevel);

        // A table with no row and no baseline for this datum: same.
        DataProtection noRows = DataProtection.with(PrecedenceTable.builder().build())
                .withoutEncryptionAtRest().baseline(Baseline.NONE).build();
        Map<String, Object> noRow = map("nota", "masked?");
        AcceptedInput.filter(noRow, map("nota", "real"), List.of(field(NOTA, List.of(), "nota")),
                noRows, plain(), "UpdateClaim", null, records::add);
        assertEquals(map("nota", "masked?"), noRow);
        assertEquals(List.of(false, true), records.stream().map(ChangeRecord::accepted).toList());
    }

    @Test
    void aWholeListInTheReceivedFormIsUnchangedOnlyAtTheSameLength() {
        GuardedField cards = field(TARJETA, List.of(), "tarjetas[]");
        String a = "4111111111111111";
        String b = "5500000000000004";
        Object ma = PROTECTION.toRecipient(a, String.class, TARJETA, "socio");
        Object mb = PROTECTION.toRecipient(b, String.class, TARJETA, "socio");

        Map<String, Object> same = map("tarjetas", list(ma, mb));
        filter(same, map("tarjetas", list(a, b)), plain(), cards);
        assertEquals(map(), same);
        assertEquals(List.of(), records);

        Map<String, Object> shorter = map("tarjetas", list(ma));
        filter(shorter, map("tarjetas", list(a, b)), plain(), cards);
        Map<String, Object> longer = map("tarjetas", list(ma, mb, mb));
        filter(longer, map("tarjetas", list(a, b)), plain(), cards);
        assertEquals(map(), shorter);
        assertEquals(map(), longer);
        assertEquals(2, records.size());
        assertEquals("tarjetas[]", records.get(0).field());
    }

    @Test
    void theRecordRolesResolverMayBeNullAndThenNobodyHoldsAny() {
        GuardedField estado = field(ESTADO, List.of(new Grant(List.of(), "owner")), "estado");
        Map<String, Object> body = map("estado", "cerrado");
        AcceptedInput.filter(body, map("owner", "ana", "estado", "abierto"), List.of(estado), PROTECTION,
                sender("socio", Set.of(), Map.of("owner", Set.of("ana"))), "UpdateClaim", null, records::add);
        assertEquals(map(), body);
        assertFalse(records.get(0).accepted());
    }

    @Test
    void recorderSenderIntentAndProtectionAreRequired() {
        List<GuardedField> fields = List.of(field(NOTA, List.of(), "nota"));
        assertThrows(NullPointerException.class, () -> AcceptedInput.filter(map("nota", "n"), null, fields,
                PROTECTION, plain(), "UpdateClaim", OWNERS, null));
        assertThrows(NullPointerException.class, () -> AcceptedInput.filter(map("nota", "n"), null, fields,
                PROTECTION, null, "UpdateClaim", OWNERS, records::add));
        assertThrows(NullPointerException.class, () -> AcceptedInput.filter(map("nota", "n"), null, fields,
                PROTECTION, plain(), null, OWNERS, records::add));
        assertThrows(NullPointerException.class, () -> AcceptedInput.filter(map("nota", "n"), null, fields,
                null, plain(), "UpdateClaim", OWNERS, records::add));
    }

    // -- the record ------------------------------------------------------

    @Test
    void ifARecordFailsNothingIsApplied() {
        Map<String, Object> body = map("estado", "cerrado", "nota", "n");
        ChangeNotRecordedException e = assertThrows(ChangeNotRecordedException.class, () ->
                AcceptedInput.filter(body, map("estado", "abierto", "nota", "m"),
                        List.of(field(ESTADO, List.of(), "estado"), field(NOTA, List.of(), "nota")),
                        PROTECTION, plain(), "UpdateClaim", OWNERS, r -> {
                            throw new IOException("audit store down");
                        }));
        assertEquals(map("estado", "cerrado", "nota", "n"), body);
        assertEquals("changeNotRecorded", e.condition());
        assertEquals("estado", e.field());
        assertInstanceOf(IOException.class, e.getCause());
        assertFalse(e.getMessage().contains("cerrado"));
    }

    @Test
    void theRecordNeverCarriesTheValue() {
        List<String> components = Arrays.stream(ChangeRecord.class.getRecordComponents())
                .map(RecordComponent::getName).toList();
        assertEquals(List.of("field", "intent", "subject", "actor", "at", "accepted"), components);

        Map<String, Object> body = map("nota", "secreto-123");
        filter(body, null, plain(), field(NOTA, List.of(), "nota"));
        assertFalse(records.get(0).toString().contains("secreto-123"));
    }

    // -- beans -----------------------------------------------------------

    /** A View as the backend builds it: a bean with setters. */
    public static class Reclamo {
        private String estado = "cerrado";
        private String texto = "sin luz";

        public String getEstado() { return estado; }
        public void setEstado(String estado) { this.estado = estado; }
        public String getTexto() { return texto; }
        public void setTexto(String texto) { this.texto = texto; }
    }

    /** A View that keeps what arrived, as the backend's do. */
    public static class ReclamoQueRecuerda extends Reclamo {
        private final Set<String> arrived = new LinkedHashSet<>(List.of("estado", "texto"));

        public Set<String> arrived() { return arrived; }
    }

    @Test
    void onABeanThePropertyBecomesNull() {
        Reclamo r = filter(new Reclamo(), null, plain(), field(ESTADO, List.of(), "estado"));
        assertNull(r.getEstado());
        assertEquals("sin luz", r.getTexto());
    }

    @Test
    void onABeanThatKeepsWhatArrivedItIsForgotten() {
        ReclamoQueRecuerda r = new ReclamoQueRecuerda();
        r.setEstado(null);
        Reclamo stored = new Reclamo();
        filter(r, stored, plain(), field(ESTADO, List.of(), "estado"));
        // A null that came is a value: taken out, forgotten, and recorded.
        assertEquals(Set.of("texto"), r.arrived());
        assertFalse(records.get(0).accepted());
    }

    @Test
    void onABeanAnUnchangedValueIsForgottenToo() {
        ReclamoQueRecuerda r = new ReclamoQueRecuerda();
        filter(r, new Reclamo(), plain(), field(ESTADO, List.of(), "estado"));
        assertNull(r.getEstado());
        assertEquals(Set.of("texto"), r.arrived());
        assertEquals(List.of(), records);
    }

    @Test
    void onABeanWhatDidNotArriveIsNothing() {
        ReclamoQueRecuerda r = new ReclamoQueRecuerda();
        r.arrived().remove("estado");
        filter(r, null, plain(), field(ESTADO, List.of(), "estado"));
        assertEquals("cerrado", r.getEstado());
        assertEquals(List.of(), records);
    }
}
