package com.jadaptive.commandintelligence.sdk;

/**
 * Risk level returned by the service.
 */
public enum Risk {
    /** Low risk. */
    LOW,
    /** Medium risk. */
    MEDIUM,
    /** High risk. */
    HIGH,
    /** Critical risk. */
    CRITICAL,
    /** Prohibited risk. */
    PROHIBITED,
    /** The risk could not be established safely. */
    UNKNOWN
}
