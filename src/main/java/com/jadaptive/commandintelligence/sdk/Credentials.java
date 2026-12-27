package com.jadaptive.commandintelligence.sdk;

import java.time.Instant;
import java.util.Objects;

/**
 * Secret OAuth and DPoP credentials.
 *
 * <p>Applications should persist this object only through a protected
 * {@link CredentialStore}. Its string representation intentionally reveals no secrets.
 */
public record Credentials(
        String deviceId,
        String accessToken,
        String refreshToken,
        String privateKeyJwk,
        Instant accessTokenExpiresAt) {

    /**
     * Validates required credential fields.
     */
    public Credentials {
        Objects.requireNonNull(deviceId, "deviceId");
        Objects.requireNonNull(accessToken, "accessToken");
        Objects.requireNonNull(refreshToken, "refreshToken");
        Objects.requireNonNull(privateKeyJwk, "privateKeyJwk");
        Objects.requireNonNull(accessTokenExpiresAt, "accessTokenExpiresAt");
    }

    /**
     * Omits all secret material from diagnostics.
     *
     * @return a redacted representation
     */
    @Override
    public String toString() {
        return "Credentials[deviceId=" + deviceId + ", redacted=true]";
    }
}
