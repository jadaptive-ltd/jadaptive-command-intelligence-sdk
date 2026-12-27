package com.jadaptive.commandintelligence.sdk;

import java.net.URI;
import java.time.Instant;

/**
 * Non-secret registration status.
 *
 * @param registered whether credentials are stored
 * @param deviceId registered device identifier
 * @param accessTokenExpiresAt access-token expiry
 * @param server API server
 */
public record ClientStatus(
        boolean registered,
        String deviceId,
        Instant accessTokenExpiresAt,
        URI server) {
}
