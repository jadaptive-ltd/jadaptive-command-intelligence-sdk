package com.jadaptive.commandintelligence.sdk;

import java.util.List;
import java.util.Optional;

/**
 * The typed result of an assessment or inspection request.
 *
 * <p>Unknown decision, risk, or state values fail closed as {@link Decision#UNRESOLVED}
 * rather than being treated as approved.
 *
 * @param decision policy decision
 * @param risk assessed risk
 * @param status optional execution state supplied by the service
 * @param executionId execution identifier
 * @param clientRequestId request correlation identifier
 * @param reason policy reason
 * @param classificationReason classifier reason
 * @param classificationSource classifier source
 * @param policyId policy identifier
 * @param policyVersion policy version
 * @param classifierVersion classifier version
 * @param inspectionRequests requested inspections
 * @param creditsUsed credits consumed by this assessment
 * @param approvalUrl approval URL, when approval is required
 * @param approvalId approval identifier, when approval is required
 */
public record AssessmentResult(
        Decision decision,
        Risk risk,
        String status,
        String executionId,
        String clientRequestId,
        String reason,
        String classificationReason,
        String classificationSource,
        String policyId,
        String policyVersion,
        String classifierVersion,
        List<Inspection> inspectionRequests,
        long creditsUsed,
        String approvalUrl,
        String approvalId) {

    /**
     * Creates a result with a defensive inspection list copy.
     */
    public AssessmentResult {
        inspectionRequests = List.copyOf(inspectionRequests == null ? List.of() : inspectionRequests);
    }

    /**
     * Returns the started execution when an identifier is present.
     *
     * @return started assessment
     */
    public Optional<StartedAssessment> started() {
        return executionId == null || !executionId.matches("[A-Za-z0-9_-]+")
                ? Optional.empty()
                : Optional.of(new StartedAssessment(executionId, clientRequestId, approvalId));
    }

    /**
     * Indicates whether policy explicitly approved the command.
     *
     * @return {@code true} only for {@link Decision#ALLOW}
     */
    public boolean allowed() {
        return decision == Decision.ALLOW
                && risk != Risk.UNKNOWN
                && risk != Risk.PROHIBITED;
    }
}
