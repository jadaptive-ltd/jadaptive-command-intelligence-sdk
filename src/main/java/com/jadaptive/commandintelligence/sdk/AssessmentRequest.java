package com.jadaptive.commandintelligence.sdk;

import java.util.Objects;

/**
 * A command assessment request.
 *
 * @param command command to classify; the SDK never executes it
 * @param sessionId caller-defined correlation identifier
 * @param context command execution context
 * @param maxCredits optional positive credit limit
 */
public record AssessmentRequest(
        String command,
        String sessionId,
        AssessmentContext context,
        Integer maxCredits) {

    /**
     * Validates required fields and the optional credit limit.
     */
    public AssessmentRequest {
        Objects.requireNonNull(command, "command");
        if (command.isBlank()) {
            throw new IllegalArgumentException("command must not be blank");
        }
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(context, "context");
        if (maxCredits != null && maxCredits <= 0) {
            throw new IllegalArgumentException("maxCredits must be positive");
        }
    }

    /**
     * Creates an assessment request without a credit limit.
     *
     * @param command command to classify
     * @param sessionId session identifier
     * @param context command context
     * @return a request
     */
    public static AssessmentRequest of(String command, String sessionId, AssessmentContext context) {
        return new AssessmentRequest(command, sessionId, context, null);
    }
}
