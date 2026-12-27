package com.jadaptive.commandintelligence.sdk;

import java.io.IOException;

/**
 * A safely summarized Command Intelligence API failure.
 *
 * <p>Messages do not include request or response bodies, tokens, private keys, or
 * OAuth error descriptions.
 */
public class CommandIntelligenceException extends IOException {
    private static final long serialVersionUID = 1L;

    private final int statusCode;

    /**
     * Creates an API failure.
     *
     * @param message safe message
     * @param statusCode HTTP status code, or {@code -1}
     */
    public CommandIntelligenceException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }

    /**
     * Creates an API failure with a cause.
     *
     * @param message safe message
     * @param cause underlying failure
     */
    public CommandIntelligenceException(String message, Throwable cause) {
        super(message, cause);
        statusCode = -1;
    }

    /** @return HTTP status, or {@code -1} when unavailable */
    public int statusCode() {
        return statusCode;
    }
}
