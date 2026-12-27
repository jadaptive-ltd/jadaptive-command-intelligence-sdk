package com.jadaptive.commandintelligence.sdk;

/**
 * Thrown when bounded approval polling expires. No command is executed.
 */
public final class ApprovalTimeoutException extends CommandIntelligenceException {
    private static final long serialVersionUID = 1L;

    /**
     * Creates an approval timeout.
     */
    public ApprovalTimeoutException() {
        super("Approval polling timed out; the assessment failed closed.", -1);
    }
}
