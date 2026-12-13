package ar.ive.spec.protection;

import java.util.List;
import java.util.Objects;

/**
 * A CLASSIFIED VALUE INSIDE AN INPUT, how to reach it, and who may set it.
 *
 * <p>{@code path} says where it is, one step per property. A step that
 * ends in {@code []} is a list: EVERY element is visited. A path whose LAST
 * step is a list is the whole list: its elements are the datum.</p>
 *
 * <p>{@code grants} only matter when the integrity is HIGH. They are
 * EXPLICIT: a field with no grant declared in the spec gets the implicit
 * one from the generated code (its derived permission), so an EMPTY list
 * here means NOBODY -- there is no default to fall back on.</p>
 *
 * <p>The generated code builds these from the spec; the library walks them
 * ({@link AcceptedInput#filter}).</p>
 */
public record GuardedField(List<String> path, Classification classification, List<Grant> grants) {

    public GuardedField {
        path = List.copyOf(Objects.requireNonNull(path, "path"));
        Objects.requireNonNull(classification, "classification");
        grants = List.copyOf(Objects.requireNonNull(grants, "grants"));
    }
}
