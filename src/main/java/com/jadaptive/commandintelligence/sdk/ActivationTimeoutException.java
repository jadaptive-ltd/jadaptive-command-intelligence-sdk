package com.jadaptive.commandintelligence.sdk;

/**
 * Thrown when device activation expires before approval.
 */
public final class ActivationTimeoutException extends CommandIntelligenceException {
    private static final long serialVersionUID = 1L;

    /**
     * Creates a device activation timeout.
     */
    public ActivationTimeoutException() {
        super("Device activation timed out.", -1);
    }
}
