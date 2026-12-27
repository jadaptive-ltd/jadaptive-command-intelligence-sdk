package com.jadaptive.commandintelligence.sdk;

/**
 * Policy decision returned by the service.
 */
public enum Decision {
    /** The command is approved by policy. */
    ALLOW,
    /** The command is denied by policy. */
    DENY,
    /** Additional caller-approved context is required. */
    INSPECTION_REQUIRED,
    /** A human must approve this assessment before use. */
    APPROVAL_REQUIRED,
    /** The response is missing, malformed, or otherwise not usable. */
    UNRESOLVED
}
