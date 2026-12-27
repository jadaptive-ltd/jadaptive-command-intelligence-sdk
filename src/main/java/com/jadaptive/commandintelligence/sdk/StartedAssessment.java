package com.jadaptive.commandintelligence.sdk;

import java.util.Objects;

/**
 * Identifier returned when an assessment starts.
 *
 * @param executionId server-side execution identifier
 * @param clientRequestId caller correlation identifier
 * @param approvalId approval identifier, when supplied by the service
 */
public record StartedAssessment(String executionId, String clientRequestId, String approvalId) {
    /**
     * Validates the execution identifier.
     */
    public StartedAssessment {
        Objects.requireNonNull(executionId, "executionId");
        if (executionId.isBlank()) {
            throw new IllegalArgumentException("executionId must not be blank");
        }
        if (approvalId != null && approvalId.isBlank()) {
            throw new IllegalArgumentException("approvalId must not be blank");
        }
    }

    /**
     * Creates a started assessment without an approval identifier.
     *
     * @param executionId server-side execution identifier
     * @param clientRequestId caller correlation identifier
     */
    public StartedAssessment(String executionId, String clientRequestId) {
        this(executionId, clientRequestId, null);
    }
}
