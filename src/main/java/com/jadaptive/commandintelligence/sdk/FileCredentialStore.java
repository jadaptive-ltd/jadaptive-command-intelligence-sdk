package com.jadaptive.commandintelligence.sdk;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Optional;
import tools.jackson.databind.ObjectMapper;

/**
 * JSON-backed credential store with owner-only file permissions where POSIX
 * permissions are available.
 *
 * <p>Applications with a platform keychain or vault should implement
 * {@link CredentialStore} for that store instead.
 */
public final class FileCredentialStore implements CredentialStore {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final Path file;

    /**
     * Creates a file-backed store.
     *
     * @param file credential file path
     */
    public FileCredentialStore(Path file) {
        this.file = file.toAbsolutePath().normalize();
    }

    @Override
    public Optional<Credentials> load() throws IOException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Credential path is not a regular file.");
        }
        ensureOwnerOnly(file);
        try {
            var node = JSON.readTree(Files.readAllBytes(file));
            return Optional.of(new Credentials(
                    required(node.path("deviceId").asString()),
                    required(node.path("accessToken").asString()),
                    required(node.path("refreshToken").asString()),
                    required(node.path("privateKeyJwk").asString()),
                    Instant.parse(required(node.path("accessTokenExpiresAt").asString()))));
        } catch (Exception e) {
            throw new IOException("Stored credentials could not be read.", e);
        }
    }

    @Override
    public void save(Credentials credentials) throws IOException {
        Path parent = file.getParent();
        if (parent != null) {
            boolean existed = Files.exists(parent);
            Files.createDirectories(parent);
            if (!existed) {
                ensureOwnerOnlyDirectory(parent);
            }
        }
        var values = new LinkedHashMap<String, Object>();
        values.put("deviceId", credentials.deviceId());
        values.put("accessToken", credentials.accessToken());
        values.put("refreshToken", credentials.refreshToken());
        values.put("privateKeyJwk", credentials.privateKeyJwk());
        values.put("accessTokenExpiresAt", credentials.accessTokenExpiresAt().toString());

        Path temporary = Files.createTempFile(parent == null ? Path.of(".") : parent,
                ".command-intelligence-", ".tmp");
        ensureOwnerOnly(temporary);
        try {
            Files.write(temporary, JSON.writeValueAsBytes(values));
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            ensureOwnerOnly(file);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    @Override
    public void delete() throws IOException {
        Files.deleteIfExists(file);
    }

    @Override
    public String toString() {
        return "FileCredentialStore[" + file + "]";
    }

    private static String required(String value) throws IOException {
        if (value == null || value.isBlank()) {
            throw new IOException("Stored credentials are incomplete.");
        }
        return value;
    }

    private static void ensureOwnerOnly(Path path) throws IOException {
        try {
            Files.setPosixFilePermissions(path, EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX providers may enforce access differently.
        }
    }

    private static void ensureOwnerOnlyDirectory(Path path) throws IOException {
        try {
            Files.setPosixFilePermissions(path, EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX providers may enforce access differently.
        }
    }
}
