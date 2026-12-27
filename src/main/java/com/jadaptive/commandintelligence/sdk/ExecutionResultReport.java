package com.jadaptive.commandintelligence.sdk;

import java.time.Instant;
import java.util.Objects;

/**
 * Outcome reported after an approved command finishes or its outcome becomes unknown.
 *
 * @param reportId caller-generated identifier for this report
 * @param status execution outcome
 * @param startedAt instant at which execution started
 * @param completedAt instant at which execution completed or observation ended
 * @param durationMs observed duration in milliseconds
 * @param exitCode process exit code, or {@code null} when unavailable
 * @param exitCodeAvailable whether an exit code was observable
 * @param stdoutBytes number of captured standard-output bytes
 * @param stderrBytes number of captured standard-error bytes
 * @param outputTruncated whether captured output was truncated
 * @param errorCategory optional caller-defined error category
 */
public record ExecutionResultReport(
        String reportId,
        ExecutionResultStatus status,
        Instant startedAt,
        Instant completedAt,
        long durationMs,
        Integer exitCode,
        boolean exitCodeAvailable,
        long stdoutBytes,
        long stderrBytes,
        boolean outputTruncated,
        String errorCategory) {
    /**
     * Validates report fields and rejects negative counts and durations.
     */
    public ExecutionResultReport {
        reportId = requireNonBlank(reportId, "reportId");
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(startedAt, "startedAt");
        Objects.requireNonNull(completedAt, "completedAt");
        requireNonNegative(durationMs, "durationMs");
        requireNonNegative(stdoutBytes, "stdoutBytes");
        requireNonNegative(stderrBytes, "stderrBytes");
        if (errorCategory != null) {
            errorCategory = errorCategory.isBlank() ? null : errorCategory;
        }
    }

    /**
     * Creates a report without an error category.
     */
    public ExecutionResultReport(
            String reportId,
            ExecutionResultStatus status,
            Instant startedAt,
            Instant completedAt,
            long durationMs,
            Integer exitCode,
            boolean exitCodeAvailable,
            long stdoutBytes,
            long stderrBytes,
            boolean outputTruncated) {
        this(reportId, status, startedAt, completedAt, durationMs, exitCode,
                exitCodeAvailable, stdoutBytes, stderrBytes, outputTruncated, null);
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }

    private static void requireNonNegative(long value, String name) {
        if (value < 0) {
            throw new IllegalArgumentException(name + " must not be negative");
        }
    }
}
