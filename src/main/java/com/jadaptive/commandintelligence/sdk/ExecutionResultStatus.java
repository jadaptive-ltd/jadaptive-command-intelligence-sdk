package com.jadaptive.commandintelligence.sdk;

/**
 * Outcome reported after command execution.
 */
public enum ExecutionResultStatus {
    /** Execution completed successfully. */
    SUCCEEDED,
    /** Execution completed with a failure. */
    FAILED,
    /** Execution timed out. */
    TIMED_OUT,
    /** Execution outcome could not be determined. */
    OUTCOME_UNKNOWN
}
