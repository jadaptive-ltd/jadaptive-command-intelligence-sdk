package com.jadaptive.commandintelligence.sdk;

import java.io.IOException;
import java.util.Optional;

/**
 * Pluggable secure storage for device credentials.
 *
 * <p>Implementations must protect the private key and tokens at rest. A caller can
 * map this interface to a platform keychain, vault, or other secret store.
 */
public interface CredentialStore {

    /**
     * Loads stored credentials.
     *
     * @return credentials, when registered
     * @throws IOException if storage cannot be read
     */
    Optional<Credentials> load() throws IOException;

    /**
     * Stores credentials atomically.
     *
     * @param credentials credentials to store
     * @throws IOException if storage cannot be written
     */
    void save(Credentials credentials) throws IOException;

    /**
     * Deletes stored credentials.
     *
     * @throws IOException if storage cannot be updated
     */
    void delete() throws IOException;
}
