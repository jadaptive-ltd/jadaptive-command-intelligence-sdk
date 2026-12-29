package com.jadaptive.commandintelligence.sdk;

import com.jadaptive.commandintelligence.sdk.internal.DpopSigner;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Thread-safe client for the Jadaptive Command Intelligence API.
 *
 * <p>The client sends commands for policy assessment only. It never executes a
 * command, including after approval.
 */
public final class CommandIntelligenceClient implements AutoCloseable {
    /** Default production API origin. */
    public static final URI DEFAULT_SERVER = URI.create("https://api.jadaptive.ai");
    /** Public production OAuth client identifier. */
    public static final String DEFAULT_CLIENT_ID = "jci-sdk";
    /** Scope required for command assessments. */
    public static final String DEFAULT_SCOPE = "commands:assess";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

    private final URI server;
    private final String clientId;
    private final String scope;
    private final String clientName;
    private final String deviceAuthorizationPath;
    private final String tokenPath;
    private final String revocationPath;
    private final CredentialStore credentialStore;
    private final HttpClient http;
    private final Duration requestTimeout;
    private final Duration approvalTimeout;
    private final Duration approvalPollInterval;
    private final Duration refreshSkew;
    private final Clock clock;
    private final Sleeper sleeper;

    private CommandIntelligenceClient(Builder builder) {
        server = withoutTrailingSlash(builder.server);
        clientId = builder.clientId;
        scope = builder.scope;
        clientName = builder.clientName;
        deviceAuthorizationPath = requirePath(builder.deviceAuthorizationPath,
                "deviceAuthorizationPath");
        tokenPath = requirePath(builder.tokenPath, "tokenPath");
        revocationPath = requirePath(builder.revocationPath, "revocationPath");
        credentialStore = builder.credentialStore;
        http = builder.http;
        requestTimeout = builder.requestTimeout;
        approvalTimeout = builder.approvalTimeout;
        approvalPollInterval = builder.approvalPollInterval;
        refreshSkew = builder.refreshSkew;
        clock = builder.clock;
        sleeper = builder.sleeper;
    }

    /**
     * Creates a builder.
     *
     * @return a client builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Starts OAuth device activation, invokes the caller's activation display or
     * redirect handler, and polls until approval.
     *
     * @param activationHandler handler that displays the user code or opens the browser
     * @return stored credentials
     * @throws IOException for an OAuth, storage, or network failure
     * @throws InterruptedException when polling is interrupted
     */
    public synchronized Credentials activate(Consumer<Activation> activationHandler)
            throws IOException, InterruptedException {
        Objects.requireNonNull(activationHandler, "activationHandler");
        if (status().registered()) {
            throw new CommandIntelligenceException("A device is already registered.", -1);
        }

        URI endpoint = resolve(deviceAuthorizationPath);
        var form = new LinkedHashMap<String, String>();
        form.put("client_id", clientId);
        form.put("scope", scope);
        form.put("device_name", clientName);
        HttpResponse<String> response = sendForm("POST", endpoint, form, null, null);
        JsonNode payload = requireJson(response, "Device activation");
        String deviceCode = requiredText(payload, "device_code", "Device activation");
        String userCode = requiredText(payload, "user_code", "Device activation");
        URI verificationUri = URI.create(requiredText(payload, "verification_uri_complete",
                "Device activation"));
        validateVerificationUri(verificationUri);
        long expiresSeconds = positiveLong(payload, "expires_in", 600);
        Duration interval = Duration.ofSeconds(Math.max(1, positiveLong(payload, "interval", 5)));
        var activation = new Activation(verificationUri, userCode, deviceCode,
                clock.instant().plusSeconds(expiresSeconds), interval);
        activationHandler.accept(activation);

        DpopSigner signer = generateSigner();
        Instant deadline = activation.expiresAt();
        while (clock.instant().isBefore(deadline)) {
            sleepUntil(interval, deadline);
            var tokenForm = new LinkedHashMap<String, String>();
            tokenForm.put("client_id", clientId);
            tokenForm.put("grant_type", DEVICE_GRANT);
            tokenForm.put("device_code", deviceCode);
            HttpResponse<String> tokenResponse = sendForm("POST", resolve(tokenPath),
                    tokenForm, signer, null);
            JsonNode tokenPayload = parseJson(tokenResponse.body(), "Device token");
            if (tokenResponse.statusCode() >= 200 && tokenResponse.statusCode() < 300
                    && tokenPayload.has("access_token")) {
                Credentials credentials = credentialsFrom(tokenPayload, signer.toPrivateKeyJwkJson());
                credentialStore.save(credentials);
                return credentials;
            }

            String error = tokenPayload.path("error").asString("");
            switch (error) {
                case "authorization_pending" -> {
                    // The server has not yet received browser approval.
                }
                case "slow_down" -> interval = interval.plusSeconds(5);
                case "expired_token" -> throw new ActivationTimeoutException();
                case "access_denied" -> throw new CommandIntelligenceException(
                        "Device activation was denied.", -1);
                default -> throw new CommandIntelligenceException(
                        "Device activation failed.", tokenResponse.statusCode());
            }
        }
        throw new ActivationTimeoutException();
    }

    /**
     * Returns registration status without exposing secret credential material.
     *
     * @return client status
     * @throws IOException when credentials cannot be read
     */
    public synchronized ClientStatus status() throws IOException {
        Optional<Credentials> credentials = credentialStore.load();
        return credentials.map(value -> new ClientStatus(true, value.deviceId(),
                value.accessTokenExpiresAt(), server))
                .orElseGet(() -> new ClientStatus(false, null, null, server));
    }

    /**
     * Revokes the registered device remotely and removes local credentials only
     * after a successful response.
     *
     * @throws IOException for a storage, OAuth, API, or network failure
     */
    public synchronized void revoke() throws IOException {
        Credentials credentials = activeCredentials();
        URI endpoint = resolve(revocationPath.replace("{deviceId}",
                encodePathSegment(credentials.deviceId())));
        HttpResponse<String> response = sendAuthenticated("DELETE", endpoint, null, credentials);
        requireSuccess(response, "Device revocation");
        credentialStore.delete();
    }

    /**
     * Assesses a command without executing it.
     *
     * @param request typed request
     * @return typed result
     * @throws IOException for an API or credential failure
     */
    public AssessmentResult assess(AssessmentRequest request) throws IOException {
        return assess(request, UUID.randomUUID().toString());
    }

    /**
     * Assesses a command with a caller-supplied identifier for idempotent retries.
     *
     * @param request typed request
     * @param clientRequestId stable correlation and idempotency identifier
     * @return typed result
     * @throws IOException for an API or credential failure
     */
    public AssessmentResult assess(AssessmentRequest request, String clientRequestId)
            throws IOException {
        Objects.requireNonNull(request, "request");
        clientRequestId = requireClientRequestId(clientRequestId);
        var body = new LinkedHashMap<String, Object>();
        body.put("command", request.command());
        body.put("sessionId", request.sessionId());
        body.put("context", context(request.context()));
        if (request.maxCredits() != null) {
            body.put("maxCredits", request.maxCredits());
        }
        body.put("clientRequestId", clientRequestId);
        HttpResponse<String> response = sendAuthenticated("POST",
                resolve("/api/v1/executions/assess"), body, activeCredentials());
        return parseAssessment(requireJson(response, "Assessment"), clientRequestId);
    }

    /**
     * Supplies caller-approved local material for an inspection request.
     *
     * @param executionId execution identifier
     * @param inspection caller-approved inspection context
     * @return updated typed result
     * @throws IOException for an API or credential failure
     */
    public AssessmentResult inspect(String executionId, InspectionContext inspection)
            throws IOException {
        return inspect(executionId, inspection, UUID.randomUUID().toString());
    }

    /**
     * Supplies inspection material with a caller-supplied identifier for idempotent retries.
     *
     * @param executionId execution identifier
     * @param inspection caller-approved inspection context
     * @param clientRequestId stable correlation and idempotency identifier
     * @return updated typed result
     * @throws IOException for an API, credential, or response correlation failure
     */
    public AssessmentResult inspect(String executionId, InspectionContext inspection,
            String clientRequestId) throws IOException {
        validateExecutionId(executionId);
        Objects.requireNonNull(inspection, "inspection");
        clientRequestId = requireClientRequestId(clientRequestId);
        var context = new LinkedHashMap<String, Object>();
        if (inspection.workingDirectory() != null) {
            context.put("workingDirectory", inspection.workingDirectory());
        }
        putIfNotEmpty(context, "scriptContents", inspection.scriptContents());
        putIfNotEmpty(context, "aliases", inspection.aliases());
        putIfNotEmpty(context, "shellFunctions", inspection.shellFunctions());
        putIfNotEmpty(context, "executablePaths", inspection.executablePaths());
        var body = Map.<String, Object>of(
                "inspectionContext", context,
                "clientRequestId", clientRequestId);
        HttpResponse<String> response = sendAuthenticated("POST",
                resolve("/api/v1/executions/" + executionId + "/inspection"),
                body, activeCredentials());
        AssessmentResult result = parseAssessment(
                requireJson(response, "Inspection"), clientRequestId);
        requireMatchingExecutionId(result, executionId, "Inspection");
        return result;
    }

    /**
     * Polls an approval-required assessment until a final decision is returned.
     * This method never executes the assessed command.
     *
     * @param started started assessment
     * @return a final assessment
     * @throws IOException for an API or credential failure
     * @throws InterruptedException when polling is interrupted
     */
    public AssessmentResult awaitApproval(StartedAssessment started)
            throws IOException, InterruptedException {
        return awaitApproval(started, approvalTimeout);
    }

    /**
     * Polls an approval-required assessment for at most the specified duration.
     *
     * @param started started assessment
     * @param timeout bounded polling duration
     * @return a final assessment
     * @throws IOException for an API or credential failure
     * @throws InterruptedException when polling is interrupted
     */
    public AssessmentResult awaitApproval(StartedAssessment started, Duration timeout)
            throws IOException, InterruptedException {
        Objects.requireNonNull(started, "started");
        Objects.requireNonNull(timeout, "timeout");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        validateExecutionId(started.executionId());
        Instant deadline = clock.instant().plus(timeout);
        do {
            Duration remaining = Duration.between(clock.instant(), deadline);
            if (remaining.isNegative() || remaining.isZero()) {
                throw new ApprovalTimeoutException();
            }
            HttpResponse<String> response = sendAuthenticated("GET",
                    resolve("/api/v1/executions/" + started.executionId() + "/approval"),
                    null, activeCredentials(), requestBound(remaining));
            AssessmentResult result = parseAssessment(requireJson(response, "Approval"), null);
            requireMatchingExecutionId(result, started.executionId(), "Approval");
            if (started.approvalId() != null
                    && !started.approvalId().equals(result.approvalId())) {
                throw new CommandIntelligenceException(
                        "Approval response did not match the requested approval.", -1);
            }
            if (result.decision() != Decision.APPROVAL_REQUIRED) {
                if (result.allowed()) {
                    return result;
                }
                if (result.decision() == Decision.DENY
                        || result.decision() == Decision.INSPECTION_REQUIRED
                        || result.decision() == Decision.UNRESOLVED) {
                    return result;
                }
            }
            sleepUntil(approvalPollInterval, deadline);
        } while (clock.instant().isBefore(deadline));
        throw new ApprovalTimeoutException();
    }

    /**
     * Reports that an approved command has started. The endpoint must acknowledge
     * the report with HTTP 202; any response body is ignored.
     *
     * @param executionId execution identifier
     * @param report typed started report
     * @throws IOException for an API, credential, or report acknowledgement failure
     */
    public void reportExecutionStarted(String executionId, ExecutionStartedReport report)
            throws IOException {
        validateExecutionId(executionId);
        Objects.requireNonNull(report, "report");
        var body = new LinkedHashMap<String, Object>();
        body.put("reportId", report.reportId());
        body.put("observedAt", report.observedAt().toString());
        HttpResponse<String> response = sendAuthenticated("POST",
                resolve("/api/v1/executions/" + executionId + "/started"),
                body, activeCredentials());
        requireStatus(response, "Execution started report", 202);
    }

    /**
     * Reports that an approved command has started.
     *
     * @param executionId execution identifier
     * @param report typed started report
     * @throws IOException for an API, credential, or report acknowledgement failure
     * @see #reportExecutionStarted(String, ExecutionStartedReport)
     */
    public void reportStarted(String executionId, ExecutionStartedReport report)
            throws IOException {
        reportExecutionStarted(executionId, report);
    }

    /**
     * Reports an observed execution result. The endpoint must acknowledge the
     * report with HTTP 202; any response body is ignored.
     *
     * @param executionId execution identifier
     * @param report typed execution result
     * @throws IOException for an API, credential, or report acknowledgement failure
     */
    public void reportExecutionResult(String executionId, ExecutionResultReport report)
            throws IOException {
        validateExecutionId(executionId);
        Objects.requireNonNull(report, "report");
        var body = new LinkedHashMap<String, Object>();
        body.put("reportId", report.reportId());
        body.put("status", report.status().name());
        body.put("startedAt", report.startedAt().toString());
        body.put("completedAt", report.completedAt().toString());
        body.put("durationMs", report.durationMs());
        body.put("exitCode", report.exitCode());
        body.put("exitCodeAvailable", report.exitCodeAvailable());
        body.put("stdoutBytes", report.stdoutBytes());
        body.put("stderrBytes", report.stderrBytes());
        body.put("outputTruncated", report.outputTruncated());
        if (report.errorCategory() != null) {
            body.put("errorCategory", report.errorCategory());
        }
        HttpResponse<String> response = sendAuthenticated("POST",
                resolve("/api/v1/executions/" + executionId + "/result"),
                body, activeCredentials());
        requireStatus(response, "Execution result report", 202);
    }

    /**
     * Reports an observed execution result.
     *
     * @param executionId execution identifier
     * @param report typed execution result
     * @throws IOException for an API, credential, or report acknowledgement failure
     * @see #reportExecutionResult(String, ExecutionResultReport)
     */
    public void reportResult(String executionId, ExecutionResultReport report)
            throws IOException {
        reportExecutionResult(executionId, report);
    }

    /**
     * Reads current account usage.
     *
     * @return typed usage
     * @throws IOException for an API or credential failure
     */
    public Usage usage() throws IOException {
        HttpResponse<String> response = sendAuthenticated("GET", resolve("/api/v1/usage/me"),
                null, activeCredentials());
        JsonNode payload = requireJson(response, "Usage");
        long used = longValue(payload, "creditsUsed", 0);
        long limit = longValue(payload, "creditsLimit", -1);
        long remaining = longValue(payload, "creditsRemaining", -1);
        String period = optionalText(payload, "period");
        var additional = new LinkedHashMap<String, String>();
        var fields = payload.properties().iterator();
        while (fields.hasNext()) {
            var field = fields.next();
            if (!List.of("creditsUsed", "creditsLimit", "creditsRemaining", "period")
                    .contains(field.getKey()) && field.getValue().isValueNode()) {
                additional.put(field.getKey(), field.getValue().asString());
            }
        }
        return new Usage(used, limit, remaining, period, additional);
    }

    @Override
    public void close() {
        if (http instanceof AutoCloseable closeable) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Closing is best-effort and cannot expose credentials.
            }
        }
    }

    private synchronized Credentials activeCredentials() throws IOException {
        Credentials credentials = credentialStore.load().orElseThrow(() ->
                new CommandIntelligenceException("No registered device.", -1));
        if (!clock.instant().plus(refreshSkew).isBefore(credentials.accessTokenExpiresAt())) {
            DpopSigner signer;
            try {
                signer = DpopSigner.fromPrivateKeyJwk(credentials.privateKeyJwk());
            } catch (GeneralSecurityException e) {
                throw new CommandIntelligenceException("Stored device credentials are invalid.", e);
            }
            var form = new LinkedHashMap<String, String>();
            form.put("grant_type", "refresh_token");
            form.put("refresh_token", credentials.refreshToken());
            HttpResponse<String> response = sendForm("POST", resolve(tokenPath), form, signer, null);
            JsonNode token = requireJson(response, "Token refresh");
            String refreshToken = token.path("refresh_token").asString(credentials.refreshToken());
            Credentials rotated = credentialsFrom(token, credentials.privateKeyJwk(),
                    credentials.deviceId(), refreshToken);
            credentialStore.save(rotated);
            return rotated;
        }
        return credentials;
    }

    private HttpResponse<String> sendAuthenticated(String method, URI endpoint,
            Object body, Credentials credentials) throws IOException {
        return sendAuthenticated(method, endpoint, body, credentials, requestTimeout);
    }

    private HttpResponse<String> sendAuthenticated(String method, URI endpoint,
            Object body, Credentials credentials, Duration timeout) throws IOException {
        DpopSigner signer = signer(credentials);
        return sendJson(method, endpoint, body, credentials.accessToken(), signer, timeout);
    }

    private HttpResponse<String> sendJson(String method, URI endpoint, Object body,
            String accessToken, DpopSigner signer, Duration timeout) throws IOException {
        String json = body == null ? null : encodeJson(body);
        var builder = HttpRequest.newBuilder(endpoint).timeout(timeout);
        if (accessToken != null) {
            builder.header("Authorization", "DPoP " + accessToken);
        }
        try {
            builder.header("DPoP", signer.createProof(method, endpoint, accessToken));
        } catch (GeneralSecurityException e) {
            throw new CommandIntelligenceException("Could not create DPoP proof.", e);
        }
        if (json != null) {
            builder.header("Content-Type", "application/json");
        }
        if (body instanceof Map<?, ?> fields
                && fields.get("clientRequestId") instanceof String requestId) {
            builder.header("X-Request-ID", requestId);
        }
        builder.method(method, json == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(json));
        return send(builder.build());
    }

    private HttpResponse<String> sendForm(String method, URI endpoint, Map<String, String> form,
            DpopSigner signer, String accessToken) throws IOException {
        String encoded = form.entrySet().stream()
                .map(entry -> encodeForm(entry.getKey()) + "=" + encodeForm(entry.getValue()))
                .reduce((left, right) -> left + "&" + right)
                .orElse("");
        var builder = HttpRequest.newBuilder(endpoint).timeout(requestTimeout)
                .header("Content-Type", "application/x-www-form-urlencoded");
        if (signer != null) {
            try {
                builder.header("DPoP", signer.createProof(method, endpoint, accessToken));
            } catch (GeneralSecurityException e) {
                throw new CommandIntelligenceException("Could not create DPoP proof.", e);
            }
        }
        if (accessToken != null) {
            builder.header("Authorization", "DPoP " + accessToken);
        }
        builder.method(method, HttpRequest.BodyPublishers.ofString(encoded));
        return send(builder.build());
    }

    private HttpResponse<String> send(HttpRequest request) throws IOException {
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            return response;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Request interrupted.", e);
        } catch (IOException e) {
            throw new CommandIntelligenceException("Command Intelligence request failed.", e);
        }
    }

    private Credentials credentialsFrom(JsonNode payload, String keyJwk) throws IOException {
        return credentialsFrom(payload, keyJwk, null, null);
    }

    private Credentials credentialsFrom(JsonNode payload, String keyJwk, String existingDeviceId,
            String existingRefreshToken) throws IOException {
        String deviceId = optionalText(payload, "device_id");
        if (deviceId == null) {
            deviceId = existingDeviceId;
        }
        if (deviceId == null) {
            throw new CommandIntelligenceException("Token response did not identify a device.", -1);
        }
        String refresh = optionalText(payload, "refresh_token");
        if (refresh == null || refresh.isBlank()) {
            refresh = Objects.requireNonNullElse(existingRefreshToken, "");
        }
        if (refresh.isBlank()) {
            throw new CommandIntelligenceException("Token response omitted a refresh token.", -1);
        }
        long expires = positiveLong(payload, "expires_in", 3600);
        return new Credentials(deviceId, requiredText(payload, "access_token", "Token"),
                refresh, keyJwk, clock.instant().plusSeconds(expires));
    }

    private DpopSigner signer(Credentials credentials) throws IOException {
        try {
            return DpopSigner.fromPrivateKeyJwk(credentials.privateKeyJwk());
        } catch (GeneralSecurityException e) {
            throw new CommandIntelligenceException("Stored device credentials are invalid.", e);
        }
    }

    private static AssessmentResult parseAssessment(JsonNode payload, String expectedRequestId) {
        Decision decision = enumValue(payload, "decision", Decision.class, Decision.UNRESOLVED);
        Risk risk = enumValue(payload, "risk", Risk.class, Risk.UNKNOWN);
        String executionId = optionalText(payload, "executionId");
        String requestId = optionalText(payload, "clientRequestId");
        if (expectedRequestId != null && !expectedRequestId.equals(requestId)) {
            decision = Decision.UNRESOLVED;
        }
        var inspections = new ArrayList<Inspection>();
        JsonNode requested = payload.path("inspectionRequests");
        if (requested.isArray() && requested.size() <= 16) {
            requested.forEach(item -> inspections.add(new Inspection(
                    optionalText(item, "type"), optionalText(item, "name"),
                    optionalText(item, "reason"))));
        }
        String status = optionalText(payload, "status");
        if (decision == Decision.ALLOW
                && (executionId == null || !executionId.matches("[A-Za-z0-9_-]+"))) {
            decision = Decision.UNRESOLVED;
        }
        if (decision == Decision.ALLOW
                && (risk == Risk.UNKNOWN || risk == Risk.PROHIBITED)) {
            decision = Decision.UNRESOLVED;
        }
        return new AssessmentResult(decision, risk, status, executionId, requestId,
                optionalText(payload, "reason"),
                optionalText(payload, "classificationReason"),
                optionalText(payload, "classificationSource"),
                optionalText(payload, "policyId"),
                optionalText(payload, "policyVersion"),
                optionalText(payload, "classifierVersion"),
                inspections, longValue(payload, "creditsUsed", 0),
                optionalText(payload, "approvalUrl"), optionalText(payload, "approvalId"));
    }

    private static void requireMatchingExecutionId(
            AssessmentResult result, String expectedExecutionId, String operation)
            throws IOException {
        if (!expectedExecutionId.equals(result.executionId())) {
            throw new CommandIntelligenceException(
                    operation + " response did not match the requested execution.", -1);
        }
    }

    private void validateVerificationUri(URI uri) throws IOException {
        if (!sameOrigin(uri, server) || !"/device/verify".equals(uri.getPath())
                || uri.getRawQuery() == null || !uri.getRawQuery().contains("user_code=")) {
            throw new CommandIntelligenceException("Unexpected device verification URL.", -1);
        }
    }

    private static boolean sameOrigin(URI left, URI right) {
        return Objects.equals(left.getScheme(), right.getScheme())
                && Objects.equals(left.getHost(), right.getHost())
                && normalizedPort(left) == normalizedPort(right);
    }

    private static int normalizedPort(URI uri) {
        if (uri.getPort() >= 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443
                : "http".equalsIgnoreCase(uri.getScheme()) ? 80 : -1;
    }

    private static URI withoutTrailingSlash(URI server) {
        String value = Objects.requireNonNull(server, "server").toString();
        return URI.create(value.endsWith("/") ? value.substring(0, value.length() - 1) : value);
    }

    private URI resolve(String path) {
        return server.resolve(path.startsWith("/") ? path : "/" + path);
    }

    private static String requirePath(String path, String name) {
        Objects.requireNonNull(path, name);
        return path.startsWith("/") ? path : "/" + path;
    }

    private static final String RULES = "/api/v1/executions/rules";

    private JsonNode rulesRequest(String method,String suffix,OperationRule.Spec body) throws IOException {
        return requireJson(sendAuthenticated(method,resolve(RULES+suffix),body,activeCredentials()),"Operation rules");
    }

    /** Lists effective workspace and local rules for this Bridge installation. */
    public List<OperationRule> listOperationRules() throws IOException {
        var response=sendAuthenticated("GET",resolve(RULES),null,activeCredentials());
        requireSuccess(response,"List operation rules");
        var payload=JSON.readTree(response.body());
        if(!payload.isArray()) throw new CommandIntelligenceException("Invalid rule list.",-1);
        return List.of(JSON.treeToValue(payload,OperationRule[].class));
    }

    /** Reads a visible rule. */
    public OperationRule getOperationRule(String id) throws IOException {
        validateExecutionId(id);
        return JSON.treeToValue(rulesRequest("GET","/"+id,null),OperationRule.class);
    }

    /** Predefines a permanent rule. Call only after explicit administrator consent. */
    public OperationRule createOperationRule(OperationRule.Spec spec) throws IOException {
        return JSON.treeToValue(rulesRequest("POST","",Objects.requireNonNull(spec)),OperationRule.class);
    }

    /** Replaces the whole rule with an administrator-defined spec. */
    public OperationRule replaceOperationRule(String id,OperationRule.Spec spec) throws IOException {
        validateExecutionId(id);
        return JSON.treeToValue(rulesRequest("PUT","/"+id,Objects.requireNonNull(spec)),OperationRule.class);
    }

    /** Revokes the rule for subsequent assessments. */
    public void revokeOperationRule(String id) throws IOException {
        validateExecutionId(id);
        requireSuccess(sendAuthenticated("DELETE",resolve(RULES+"/"+id),null,activeCredentials()),"Revoke rule");
    }

    private static String requireClientRequestId(String clientRequestId) {
        Objects.requireNonNull(clientRequestId, "clientRequestId");
        if (clientRequestId.isBlank()) {
            throw new IllegalArgumentException("clientRequestId must not be blank");
        }
        return clientRequestId;
    }

    private static void validateExecutionId(String executionId) throws IOException {
        if (executionId == null || !executionId.matches("[A-Za-z0-9_-]+")) {
            throw new CommandIntelligenceException("Invalid execution identifier.", -1);
        }
    }

    private JsonNode requireJson(HttpResponse<String> response, String operation)
            throws IOException {
        requireSuccess(response, operation);
        return parseJson(response.body(), operation);
    }

    private static void requireSuccess(HttpResponse<String> response, String operation)
            throws IOException {
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new CommandIntelligenceException(operation + " failed.",
                    response.statusCode());
        }
    }

    private static void requireStatus(
            HttpResponse<String> response, String operation, int expectedStatus)
            throws IOException {
        if (response.statusCode() != expectedStatus) {
            throw new CommandIntelligenceException(operation + " failed.",
                    response.statusCode());
        }
    }

    private static JsonNode parseJson(String body, String operation) throws IOException {
        try {
            JsonNode node = JSON.readTree(body);
            if (node == null || !node.isObject()) {
                throw new IOException();
            }
            return node;
        } catch (Exception e) {
            throw new CommandIntelligenceException(operation + " returned invalid JSON.", -1);
        }
    }

    private static <E extends Enum<E>> E enumValue(JsonNode node, String field, Class<E> type,
            E fallback) {
        String value = node.path(field).asString("");
        if (value.isBlank()) {
            return fallback;
        }
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private static String requiredText(JsonNode node, String field, String operation)
            throws IOException {
        String value = optionalText(node, field);
        if (value == null || value.isBlank()) {
            throw new CommandIntelligenceException(operation + " response is incomplete.", -1);
        }
        return value;
    }

    private static String optionalText(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isNull() || value.isMissingNode() || !value.isValueNode()
                ? null : value.asString();
    }

    private static long longValue(JsonNode node, String field, long fallback) {
        JsonNode value = node.path(field);
        if (!value.isIntegralNumber()) {
            return fallback;
        }
        return value.asLong(fallback);
    }

    private static long positiveLong(JsonNode node, String field, long fallback) {
        long value = longValue(node, field, fallback);
        return value > 0 ? value : fallback;
    }

    private static Map<String, Object> context(AssessmentContext context) {
        var values = new LinkedHashMap<String, Object>();
        values.put("operatingSystem", context.operatingSystem());
        values.put("shellType", context.shellType());
        if (context.workingDirectory() != null) {
            values.put("workingDirectory", context.workingDirectory());
        }
        values.put("persistentShell", context.persistentShell());
        return values;
    }

    private static void putIfNotEmpty(Map<String, Object> target, String key,
            Map<String, String> value) {
        if (!value.isEmpty()) {
            target.put(key, value);
        }
    }

    private static String encodeJson(Object body) throws IOException {
        try {
            return JSON.writeValueAsString(body);
        } catch (Exception e) {
            throw new CommandIntelligenceException("Could not encode request.", e);
        }
    }

    private static String encodeForm(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String encodePathSegment(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private Duration requestBound(Duration remaining) {
        return requestTimeout.compareTo(remaining) < 0 ? requestTimeout : remaining;
    }

    private DpopSigner generateSigner() throws IOException {
        try {
            return DpopSigner.generate();
        } catch (GeneralSecurityException e) {
            throw new CommandIntelligenceException("Could not create device key.", e);
        }
    }

    private void sleepUntil(Duration interval, Instant deadline) throws InterruptedException {
        Duration remaining = Duration.between(clock.instant(), deadline);
        if (remaining.isNegative() || remaining.isZero()) {
            return;
        }
        Duration sleep = interval.compareTo(remaining) < 0 ? interval : remaining;
        if (sleep.isNegative() || sleep.isZero()) {
            return;
        }
        long millis = sleep.toMillis();
        sleeper.sleep(millis > 0 ? millis : 1);
    }

    /**
     * Builder for {@link CommandIntelligenceClient}.
     */
    public static final class Builder {
        private URI server = DEFAULT_SERVER;
        private String clientId = DEFAULT_CLIENT_ID;
        private String scope = DEFAULT_SCOPE;
        private String clientName = "Command Intelligence Java SDK";
        private String deviceAuthorizationPath = "/oauth2/device_authorization";
        private String tokenPath = "/oauth2/token";
        private String revocationPath = "/api/v1/devices/{deviceId}";
        private CredentialStore credentialStore = new InMemoryCredentialStore();
        private HttpClient http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8)).build();
        private Duration requestTimeout = Duration.ofSeconds(60);
        private Duration approvalTimeout = Duration.ofSeconds(60);
        private Duration approvalPollInterval = Duration.ofSeconds(2);
        private Duration refreshSkew = Duration.ofSeconds(60);
        private Clock clock = Clock.systemUTC();
        private Sleeper sleeper = Thread::sleep;

        /** @param server API origin
         *  @return this builder */
        public Builder server(URI server) {
            this.server = Objects.requireNonNull(server, "server");
            return this;
        }

        /** @param clientId OAuth public client identifier
         *  @return this builder */
        public Builder clientId(String clientId) {
            this.clientId = nonBlank(clientId, "clientId");
            return this;
        }

        /** @param scope OAuth scope
         *  @return this builder */
        public Builder scope(String scope) {
            this.scope = nonBlank(scope, "scope");
            return this;
        }

        /** @param deviceName human-readable device name shown during activation
         *  @return this builder */
        public Builder deviceName(String deviceName) {
            this.clientName = nonBlank(deviceName, "deviceName");
            return this;
        }

        /** @param credentialStore protected credential storage
         *  @return this builder */
        public Builder credentialStore(CredentialStore credentialStore) {
            this.credentialStore = Objects.requireNonNull(credentialStore, "credentialStore");
            return this;
        }

        /** @param http HTTP client
         *  @return this builder */
        public Builder httpClient(HttpClient http) {
            this.http = Objects.requireNonNull(http, "http");
            return this;
        }

        /** @param timeout request timeout
         *  @return this builder */
        public Builder requestTimeout(Duration timeout) {
            requestTimeout = positive(timeout, "timeout");
            return this;
        }

        /** @param timeout approval timeout
         *  @return this builder */
        public Builder approvalTimeout(Duration timeout) {
            approvalTimeout = positive(timeout, "timeout");
            return this;
        }

        /** @param interval approval polling interval
         *  @return this builder */
        public Builder approvalPollInterval(Duration interval) {
            approvalPollInterval = positive(interval, "interval");
            return this;
        }

        /** @param path relative device authorization endpoint
         *  @return this builder */
        public Builder deviceAuthorizationPath(String path) {
            deviceAuthorizationPath = requirePath(path, "path");
            return this;
        }

        /** @param path relative OAuth token endpoint
         *  @return this builder */
        public Builder tokenPath(String path) {
            tokenPath = requirePath(path, "path");
            return this;
        }

        /** @param path relative revocation endpoint containing {@code {deviceId}}
         *  @return this builder */
        public Builder revocationPath(String path) {
            revocationPath = requirePath(path, "path");
            if (!revocationPath.contains("{deviceId}")) {
                throw new IllegalArgumentException("path must contain {deviceId}");
            }
            return this;
        }

        /** @param skew early access-token refresh window
         *  @return this builder */
        public Builder refreshSkew(Duration skew) {
            refreshSkew = Objects.requireNonNull(skew, "skew");
            if (skew.isNegative()) {
                throw new IllegalArgumentException("skew must not be negative");
            }
            return this;
        }

        /** @param clock clock used for expiry and polling
         *  @return this builder */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Test hook for replacing sleeps. Checked interruptions must be represented by
         * throwing from the consumer and interrupting the current thread.
         *
         * @param sleeper sleep implementation accepting milliseconds
         * @return this builder
         */
        public Builder sleeper(Sleeper sleeper) {
            this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
            return this;
        }

        /**
         * Builds a client.
         *
         * @return configured client
         */
        public CommandIntelligenceClient build() {
            return new CommandIntelligenceClient(this);
        }

        private static String nonBlank(String value, String name) {
            Objects.requireNonNull(value, name);
            if (value.isBlank()) {
                throw new IllegalArgumentException(name + " must not be blank");
            }
            return value;
        }

        private static Duration positive(Duration value, String name) {
            Objects.requireNonNull(value, name);
            if (value.isNegative() || value.isZero()) {
                throw new IllegalArgumentException(name + " must be positive");
            }
            return value;
        }
    }

    /**
     * Interruptible delay implementation, primarily useful for deterministic tests.
     */
    @FunctionalInterface
    public interface Sleeper {
        /**
         * Waits for the requested duration.
         *
         * @param milliseconds duration in milliseconds
         * @throws InterruptedException if interrupted
         */
        void sleep(long milliseconds) throws InterruptedException;
    }
}
