package com.jadaptive.commandintelligence.sdk;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Browser activation information for an OAuth device grant.
 *
 * <p>Applications should show {@link #userCode()} to the user and pass
 * {@link #verificationUri()} to their browser launcher through {@link #redirect(Consumer)}.
 */
public final class Activation {
    private final URI verificationUri;
    private final String userCode;
    private final String deviceCode;
    private final Instant expiresAt;
    private final Duration pollInterval;

    Activation(URI verificationUri, String userCode, String deviceCode, Instant expiresAt,
            Duration pollInterval) {
        this.verificationUri = Objects.requireNonNull(verificationUri, "verificationUri");
        this.userCode = Objects.requireNonNull(userCode, "userCode");
        this.deviceCode = Objects.requireNonNull(deviceCode, "deviceCode");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
        this.pollInterval = Objects.requireNonNull(pollInterval, "pollInterval");
    }

    /**
     * Opens the activation flow through an application-provided browser launcher.
     *
     * @param browserRedirect browser or redirect callback
     */
    public void redirect(Consumer<URI> browserRedirect) {
        Objects.requireNonNull(browserRedirect, "browserRedirect").accept(verificationUri);
    }

    /** @return complete browser verification URL */
    public URI verificationUri() {
        return verificationUri;
    }

    /** @return short code to display to the user */
    public String userCode() {
        return userCode;
    }

    /** @return activation expiry */
    public Instant expiresAt() {
        return expiresAt;
    }

    /** @return server-suggested minimum polling interval */
    public Duration pollInterval() {
        return pollInterval;
    }

    String deviceCode() {
        return deviceCode;
    }

    @Override
    public String toString() {
        return "Activation[verificationUri=" + verificationUri + ", userCode=" + userCode
                + ", expiresAt=" + expiresAt + "]";
    }
}
