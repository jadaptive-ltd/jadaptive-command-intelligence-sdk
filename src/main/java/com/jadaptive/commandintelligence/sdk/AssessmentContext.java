package com.jadaptive.commandintelligence.sdk;

import java.util.Objects;

/**
 * Non-secret execution context supplied with an assessment.
 *
 * @param operatingSystem operating system name
 * @param shellType shell name
 * @param workingDirectory working directory
 * @param persistentShell whether the originating shell is persistent
 */
public record AssessmentContext(
        String operatingSystem,
        String shellType,
        String workingDirectory,
        boolean persistentShell) {

    /**
     * Validates required context fields.
     */
    public AssessmentContext {
        Objects.requireNonNull(operatingSystem, "operatingSystem");
        Objects.requireNonNull(shellType, "shellType");
    }
}
