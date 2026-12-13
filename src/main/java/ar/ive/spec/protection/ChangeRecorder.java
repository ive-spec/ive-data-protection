package ar.ive.spec.protection;

import java.lang.System.Logger.Level;

/**
 * WHERE A {@link ChangeRecord} IS WRITTEN: an audit table, an event stream,
 * the log.
 *
 * <p>IF IT CANNOT BE WRITTEN, IT IS NOT APPLIED: {@link AcceptedInput#filter}
 * turns any failure into {@link ChangeNotRecordedException} and the service
 * never runs. So an implementation must THROW when it could not write --
 * swallowing the failure would apply a change nobody can trace.</p>
 */
@FunctionalInterface
public interface ChangeRecorder {

    void record(ChangeRecord record) throws Exception;

    /**
     * One structured log line per record, the default. Enough to know what
     * happened; a deployment that needs an audit trail it can query plugs
     * its own.
     */
    ChangeRecorder LOG = record -> System.getLogger(ChangeRecorder.class.getName()).log(Level.INFO,
            "change-record field=" + record.field()
                    + " intent=" + record.intent()
                    + " subject=" + record.subject()
                    + " actor=" + record.actor()
                    + " at=" + record.at()
                    + " accepted=" + record.accepted());
}
