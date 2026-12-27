package com.jadaptive.commandintelligence.sdk;

import java.util.Map;

/**
 * Current account usage.
 *
 * @param creditsUsed credits used in the service-defined period
 * @param creditsLimit service-defined credit limit, or {@code -1} when absent
 * @param creditsRemaining remaining credits, or {@code -1} when absent
 * @param period service-defined usage period
 * @param additionalFields unmodelled numeric or textual usage fields
 */
public record Usage(
        long creditsUsed,
        long creditsLimit,
        long creditsRemaining,
        String period,
        Map<String, String> additionalFields) {

    /**
     * Creates usage data with a defensive field-map copy.
     */
    public Usage {
        additionalFields = additionalFields == null ? Map.of() : Map.copyOf(additionalFields);
    }
}
