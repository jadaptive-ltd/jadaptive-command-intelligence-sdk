package com.jadaptive.commandintelligence.sdk;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Caller-approved material supplied in response to inspection requests.
 *
 * @param workingDirectory optional working directory
 * @param scriptContents script names mapped to approved contents
 * @param aliases alias names mapped to approved values
 * @param shellFunctions function names mapped to approved definitions
 * @param executablePaths executable names mapped to approved paths
 */
public record InspectionContext(
        String workingDirectory,
        Map<String, String> scriptContents,
        Map<String, String> aliases,
        Map<String, String> shellFunctions,
        Map<String, String> executablePaths) {

    /**
     * Creates an inspection context with defensive map copies.
     */
    public InspectionContext {
        scriptContents = immutable(scriptContents);
        aliases = immutable(aliases);
        shellFunctions = immutable(shellFunctions);
        executablePaths = immutable(executablePaths);
    }

    /**
     * Creates an empty context.
     *
     * @return an empty inspection context
     */
    public static InspectionContext empty() {
        return new InspectionContext(null, Map.of(), Map.of(), Map.of(), Map.of());
    }

    private static Map<String, String> immutable(Map<String, String> values) {
        if (values == null || values.isEmpty()) {
            return Map.of();
        }
        return Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }
}
