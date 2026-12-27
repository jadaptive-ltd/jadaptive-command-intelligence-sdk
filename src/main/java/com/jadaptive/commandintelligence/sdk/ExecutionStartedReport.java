package com.jadaptive.commandintelligence.sdk;

import java.time.Instant;
import java.util.Objects;

/**
 * Observation reported when an approved command starts executing.
 *
 * @param reportId caller-generated identifier for this report
 * @param observedAt instant at which execution was observed to start
 */
public record ExecutionStartedReport(String reportId, Instant observedAt) {
    /**
     * Validates the report.
     */
    public ExecutionStartedReport {
        reportId = requireNonBlank(reportId, "reportId");
        Objects.requireNonNull(observedAt, "observedAt");
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
