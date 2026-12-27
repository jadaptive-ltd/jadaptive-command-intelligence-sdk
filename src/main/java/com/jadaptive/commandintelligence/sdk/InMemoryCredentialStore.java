package com.jadaptive.commandintelligence.sdk;

import java.util.Optional;

/**
 * Volatile credential store for short-lived applications and tests.
 */
public final class InMemoryCredentialStore implements CredentialStore {
    private Credentials credentials;

    @Override
    public synchronized Optional<Credentials> load() {
        return Optional.ofNullable(credentials);
    }

    @Override
    public synchronized void save(Credentials credentials) {
        this.credentials = credentials;
    }

    @Override
    public synchronized void delete() {
        credentials = null;
    }
}
