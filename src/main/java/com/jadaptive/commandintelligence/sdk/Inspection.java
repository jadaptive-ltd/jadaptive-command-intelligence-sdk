package com.jadaptive.commandintelligence.sdk;

/**
 * A piece of local context requested by the assessment service.
 *
 * @param type inspection type
 * @param name requested item name
 * @param reason reason supplied by the service
 */
public record Inspection(String type, String name, String reason) {
}
