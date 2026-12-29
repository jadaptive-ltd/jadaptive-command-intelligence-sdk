package com.jadaptive.commandintelligence.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import java.security.AlgorithmParameters;

final class CommandIntelligenceClientTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Decoder BASE64 = Base64.getUrlDecoder();
    private MockApi api;

    @BeforeEach
    void startApi() throws IOException {
        api = new MockApi();
    }

    @AfterEach
    void stopApi() {
        if (api != null) {
            api.close();
        }
    }

    @Test
    void managesBridgeRulesWithProof() throws Exception {
        try(var client=api.client(new InMemoryCredentialStore(),Duration.ofSeconds(30)).sleeper(ms->{}).build()) {
            client.activate(a->{});
            var spec=OperationRule.Spec.account(OperationRule.Action.BLOCK,"restart example","example",22,"user");
            var rule=client.createOperationRule(spec);
            assertEquals(spec,rule.spec());
            assertEquals(rule,client.listOperationRules().get(0));
            assertEquals(rule,client.getOperationRule(rule.id()));
            assertEquals(rule,client.replaceOperationRule(rule.id(),spec));
            client.revokeOperationRule(rule.id());
            assertThrows(java.io.IOException.class,()->client.getOperationRule("../usage"));
        }
    }

    @Test
    void exercisesActivationAssessInspectionApprovalUsageAndRevocation() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30))
                .sleeper(milliseconds -> { })
                .build()) {
            AtomicInteger activations = new AtomicInteger();
            Credentials credentials = client.activate(activation -> {
                activations.incrementAndGet();
                assertEquals("ABCD-EFGH", activation.userCode());
                assertEquals(api.base.resolve("/device/verify?user_code=ABCD-EFGH"),
                        activation.verificationUri());
                activation.redirect(uri -> assertEquals(activation.verificationUri(), uri));
            });

            assertEquals(1, activations.get());
            assertEquals(2, api.deviceTokenPolls.get());
            assertEquals("device-123", credentials.deviceId());
            assertTrue(client.status().registered());
            assertFalse(credentials.toString().contains(credentials.accessToken()));
            assertEquals("jci-sdk", api.deviceClientId);

            var request = new AssessmentRequest("git status", "session-1",
                    new AssessmentContext("Linux", "bash", "/workspace", false), 7);
            AssessmentResult inspection = client.assess(request, "assess-42");
            assertEquals(Decision.INSPECTION_REQUIRED, inspection.decision());
            assertEquals(3, inspection.creditsUsed());
            assertEquals("exec_123", inspection.executionId());
            assertEquals("assess-42", api.lastAssessmentRequestId);

            AssessmentResult approval = client.inspect(inspection.executionId(),
                    new InspectionContext("/workspace", Map.of(),
                            Map.of("g", "git"), Map.of(), Map.of()), "inspect-42");
            assertEquals(Decision.APPROVAL_REQUIRED, approval.decision());
            assertEquals("approval-9", approval.approvalId());
            assertEquals("inspect-42", api.lastInspectionRequestId);
            assertNotNull(approval.approvalUrl());
            assertEquals(Decision.ALLOW,
                    client.awaitApproval(approval.started().orElseThrow()).decision());
            assertEquals(2, api.approvalPolls.get());

            assertEquals(8, client.usage().creditsUsed());
            assertEquals(42, client.usage().additionalFields().size() >= 1
                    ? Long.parseLong(client.usage().additionalFields().get("requests")) : 0);
            client.revoke();
            assertFalse(client.status().registered());
            assertEquals(1, api.revocations.get());
        }

        assertTrue(api.verifiedDpopProofs.get() >= 6);
    }

    @Test
    void refreshesAndRotatesBothTokensBeforeARequest() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30))
                .sleeper(milliseconds -> { })
                .build()) {
            Credentials initial = client.activate(ignored -> { });
            store.save(new Credentials(initial.deviceId(), initial.accessToken(),
                    initial.refreshToken(), initial.privateKeyJwk(),
                    Instant.now().minusSeconds(120)));

            AssessmentResult result = client.assess(AssessmentRequest.of(
                    "ls", "session-refresh",
                    new AssessmentContext("Linux", "sh", "/tmp", false)));
            assertEquals(Decision.INSPECTION_REQUIRED, result.decision());
            assertEquals(1, api.refreshes.get());
            Credentials rotated = store.load().orElseThrow();
            assertEquals("access-rotated", rotated.accessToken());
            assertEquals("refresh-rotated", rotated.refreshToken());
            assertEquals("DPoP access-rotated", api.lastAuthenticatedHeader);
        }
    }

    @Test
    void approvalTimesOutAndFailsClosed() throws Exception {
        api.alwaysApprovalRequired = true;
        var store = new InMemoryCredentialStore();
        var clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        try (var client = api.client(store, Duration.ofSeconds(30))
                .clock(clock)
                .approvalPollInterval(Duration.ofSeconds(1))
                .sleeper(clock::advanceMillis)
                .build()) {
            client.activate(ignored -> { });
            var approval = new StartedAssessment("exec_123", "request-1");
            Instant before = clock.instant();
            assertThrows(ApprovalTimeoutException.class,
                    () -> client.awaitApproval(approval, Duration.ofMillis(250)));
            assertFalse(clock.instant().isAfter(before.plusMillis(250)));
        }
    }

    @Test
    void rejectsMismatchedApprovalExecutionAndUnknownAllowRisk() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30))
                .sleeper(milliseconds -> { })
                .build()) {
            client.activate(ignored -> { });
            api.wrongApprovalExecution = true;
            assertThrows(CommandIntelligenceException.class, () -> client.awaitApproval(
                    new StartedAssessment("exec_123", "request-1")));

            api.unknownAssessmentRisk = true;
            AssessmentResult result = client.assess(new AssessmentRequest(
                    "ls", "session-unknown",
                    new AssessmentContext("Linux", "sh", "/tmp", false), 7));
            assertEquals(Decision.UNRESOLVED, result.decision());
            assertFalse(result.allowed());
        }
    }

    @Test
    void failsClosedForProhibitedAllowRisk() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30)).build()) {
            client.activate(ignored -> { });
            api.prohibitedAssessmentRisk = true;
            AssessmentResult result = client.assess(AssessmentRequest.of(
                    "ls", "session-prohibited",
                    new AssessmentContext("Linux", "sh", "/tmp", false)));

            assertEquals(Risk.PROHIBITED, result.risk());
            assertEquals(Decision.UNRESOLVED, result.decision());
            assertFalse(result.allowed());
        }
    }

    @Test
    void failsClosedForMissingAllowExecutionAndRejectsCorrelationMismatches() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30))
                .sleeper(milliseconds -> { })
                .build()) {
            client.activate(ignored -> { });
            api.allowAssessment = true;
            api.assessmentExecutionId = null;
            AssessmentResult missingExecution = client.assess(AssessmentRequest.of(
                    "true", "missing-execution",
                    new AssessmentContext("Linux", "sh", "/tmp", false)), "allow-request");
            assertEquals(Decision.UNRESOLVED, missingExecution.decision());
            assertFalse(missingExecution.allowed());

            api.assessmentExecutionId = "bad/execution";
            AssessmentResult invalidExecution = client.assess(AssessmentRequest.of(
                    "true", "invalid-execution",
                    new AssessmentContext("Linux", "sh", "/tmp", false)), "allow-request-2");
            assertEquals(Decision.UNRESOLVED, invalidExecution.decision());

            api.allowAssessment = false;
            api.wrongInspectionExecution = true;
            assertThrows(CommandIntelligenceException.class,
                    () -> client.inspect("exec_123", new InspectionContext(
                            "/tmp", Map.of(), Map.of("g", "git"), Map.of(), Map.of()),
                            "inspect-mismatch"));
            api.wrongInspectionExecution = false;

            assertThrows(CommandIntelligenceException.class, () -> client.awaitApproval(
                    new StartedAssessment("exec_123", "request-1", "approval-other")));
        }
    }

    @Test
    void reportsExecutionObservationsWithDpopAndRequiresAcceptedResponses() throws Exception {
        var store = new InMemoryCredentialStore();
        try (var client = api.client(store, Duration.ofSeconds(30))
                .sleeper(milliseconds -> { })
                .build()) {
            client.activate(ignored -> { });
            Instant startedAt = Instant.parse("2026-12-27T12:00:00.123Z");
            client.reportExecutionStarted("exec_123",
                    new ExecutionStartedReport("started-1", startedAt));
            client.reportExecutionResult("exec_123", new ExecutionResultReport(
                    "result-1", ExecutionResultStatus.OUTCOME_UNKNOWN,
                    startedAt, Instant.parse("2026-12-27T12:00:01.373Z"),
                    1250, null, false, 12, 8, true, "signal_lost"));
            client.reportResult("exec_123", new ExecutionResultReport(
                    "result-2", ExecutionResultStatus.FAILED, startedAt,
                    Instant.parse("2026-12-27T12:00:01.373Z"),
                    1250, 1, true, 0, 0, false));
            assertEquals(1, api.startedReports.get());
            assertEquals(2, api.resultReports.get());
            assertEquals("DPoP access-initial", api.lastAuthenticatedHeader);

            api.reportStatus = 200;
            CommandIntelligenceException failure = assertThrows(
                    CommandIntelligenceException.class,
                    () -> client.reportExecutionStarted("exec_123",
                            new ExecutionStartedReport("started-2", startedAt)));
            assertEquals(200, failure.statusCode());
        }
        assertTrue(api.verifiedDpopProofs.get() >= 5);
    }

    @Test
    void validatesExecutionReportFields() {
        Instant now = Instant.parse("2026-12-27T12:00:00Z");
        assertThrows(IllegalArgumentException.class,
                () -> new ExecutionStartedReport(" ", now));
        assertThrows(IllegalArgumentException.class,
                () -> new ExecutionResultReport(
                        "result", ExecutionResultStatus.FAILED, now, now,
                        -1, null, false, 0, 0, false));
        assertThrows(IllegalArgumentException.class,
                () -> new ExecutionResultReport(
                        "result", ExecutionResultStatus.FAILED, now, now,
                        0, null, false, -1, 0, false));
    }

    @Test
    void rejectsUnsafeInputsAndRedactsCredentials() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> new AssessmentRequest(
                "ls", "session", new AssessmentContext("Linux", "sh", "/", false), 0));
        var credentials = new Credentials("device", "secret-access", "secret-refresh",
                "{\"d\":\"secret-key\"}", Instant.now());
        String rendered = credentials.toString();
        assertFalse(rendered.contains("secret-access"));
        assertFalse(rendered.contains("secret-refresh"));
        assertFalse(rendered.contains("secret-key"));
    }

    @Test
    void fileStoreRoundTripsAndDeletes() throws Exception {
        var path = Files.createTempDirectory("command-intelligence-test")
                .resolve("credentials.json");
        var store = new FileCredentialStore(path);
        var credentials = new Credentials("device", "access", "refresh", "{}", Instant.now());
        store.save(credentials);
        assertEquals(credentials, store.load().orElseThrow());
        store.delete();
        assertTrue(store.load().isEmpty());
    }

    private static final class MutableClock extends Clock {
        private Instant instant;

        MutableClock(Instant instant) {
            this.instant = instant;
        }

        void advanceMillis(long milliseconds) {
            instant = instant.plusMillis(milliseconds);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }

    private static final class MockApi implements AutoCloseable {
        private final HttpServer server;
        private final AtomicInteger deviceTokenPolls = new AtomicInteger();
        private final AtomicInteger approvalPolls = new AtomicInteger();
        private final AtomicInteger refreshes = new AtomicInteger();
        private final AtomicInteger revocations = new AtomicInteger();
        private final AtomicInteger startedReports = new AtomicInteger();
        private final AtomicInteger resultReports = new AtomicInteger();
        private final AtomicInteger verifiedDpopProofs = new AtomicInteger();
        private volatile boolean alwaysApprovalRequired;
        private volatile boolean wrongApprovalExecution;
        private volatile boolean wrongInspectionExecution;
        private volatile boolean unknownAssessmentRisk;
        private volatile boolean prohibitedAssessmentRisk;
        private volatile boolean allowAssessment;
        private volatile String assessmentExecutionId = "exec_123";
        private volatile int reportStatus = 202;
        private volatile String lastAuthenticatedHeader;
        private volatile String lastAssessmentRequestId;
        private volatile String lastInspectionRequestId;
        private volatile String deviceClientId;
        private final URI base;

        MockApi() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            base = URI.create("http://localhost:" + server.getAddress().getPort());
            server.createContext("/", this::handle);
            server.start();
        }

        CommandIntelligenceClient.Builder client(CredentialStore store, Duration timeout) {
            return CommandIntelligenceClient.builder()
                    .server(base)
                    .credentialStore(store)
                    .requestTimeout(timeout);
        }

        private void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            byte[] bytes = exchange.getRequestBody().readAllBytes();
            String body = new String(bytes, StandardCharsets.UTF_8);
            verifyProof(exchange, method);
            try {
                if ("POST".equals(method) && "/oauth2/device_authorization".equals(path)) {
                    deviceClientId = form(body).get("client_id");
                    json(exchange, 200, """
                            {
                              "device_code":"device-code",
                              "user_code":"ABCD-EFGH",
                              "verification_uri_complete":"%s/device/verify?user_code=ABCD-EFGH",
                              "expires_in":60,
                              "interval":1
                            }
                            """.formatted(base));
                } else if ("POST".equals(method) && "/oauth2/token".equals(path)) {
                    token(exchange, form(body));
                } else if ("POST".equals(method) && "/api/v1/executions/assess".equals(path)) {
                    JsonNode request = JSON.readTree(body);
                    assertTrue(request.path("maxCredits").asInt(-1) == 7
                            || request.path("maxCredits").isMissingNode());
                    lastAuthenticatedHeader = exchange.getRequestHeaders().getFirst("Authorization");
                    String requestId = request.path("clientRequestId").asString();
                    lastAssessmentRequestId = requestId;
                    assertEquals(requestId, exchange.getRequestHeaders().getFirst("X-Request-ID"));
                    String decision = allowAssessment || unknownAssessmentRisk
                            || prohibitedAssessmentRisk
                            ? "ALLOW" : "INSPECTION_REQUIRED";
                    String risk = prohibitedAssessmentRisk
                            ? "PROHIBITED" : unknownAssessmentRisk ? "UNKNOWN" : "MEDIUM";
                    String executionId = assessmentExecutionId == null ? ""
                            : ",\"executionId\":\"" + assessmentExecutionId + "\"";
                    json(exchange, 200, """
                            {
                              "decision":"%s",
                              "risk":"%s"
                              %s,
                              "clientRequestId":"%s",
                              "creditsUsed":3,
                              "inspectionRequests":[
                                {"type":"WORKING_DIRECTORY","name":"cwd","reason":"Policy context"}
                              ]
                            }
                            """.formatted(decision, risk, executionId, requestId));
                } else if ("POST".equals(method)
                        && "/api/v1/executions/exec_123/inspection".equals(path)) {
                    JsonNode request = JSON.readTree(body);
                    assertTrue(request.path("inspectionContext").has("aliases"));
                    lastInspectionRequestId = request.path("clientRequestId").asString();
                    String response = assessment("APPROVAL_REQUIRED", lastInspectionRequestId);
                    if (wrongInspectionExecution) {
                        response = response.replace("exec_123", "exec_other");
                    }
                    json(exchange, 200, response);
                } else if ("GET".equals(method)
                        && "/api/v1/executions/exec_123/approval".equals(path)) {
                    int count = approvalPolls.incrementAndGet();
                    String response = assessment(alwaysApprovalRequired || count == 1
                            ? "APPROVAL_REQUIRED" : "ALLOW");
                    if (wrongApprovalExecution) {
                        response = response.replace("exec_123", "exec_other");
                    }
                    json(exchange, 200, response);
                } else if ("POST".equals(method)
                        && "/api/v1/executions/exec_123/started".equals(path)) {
                    lastAuthenticatedHeader =
                            exchange.getRequestHeaders().getFirst("Authorization");
                    assertNotNull(lastAuthenticatedHeader);
                    JsonNode request = JSON.readTree(body);
                    assertEquals("started-" + (startedReports.get() + 1),
                            request.path("reportId").asString());
                    assertEquals("2026-12-27T12:00:00.123Z",
                            request.path("observedAt").asString());
                    assertEquals(2, request.size());
                    startedReports.incrementAndGet();
                    empty(exchange, reportStatus);
                } else if ("POST".equals(method)
                        && "/api/v1/executions/exec_123/result".equals(path)) {
                    lastAuthenticatedHeader =
                            exchange.getRequestHeaders().getFirst("Authorization");
                    assertNotNull(lastAuthenticatedHeader);
                    JsonNode request = JSON.readTree(body);
                    assertEquals("2026-12-27T12:00:00.123Z",
                            request.path("startedAt").asString());
                    assertEquals("2026-12-27T12:00:01.373Z",
                            request.path("completedAt").asString());
                    assertEquals(1250, request.path("durationMs").asLong());
                    if ("result-1".equals(request.path("reportId").asString())) {
                        assertEquals("OUTCOME_UNKNOWN", request.path("status").asString());
                        assertTrue(request.path("exitCode").isNull());
                        assertFalse(request.path("exitCodeAvailable").asBoolean());
                        assertEquals(12, request.path("stdoutBytes").asLong());
                        assertEquals(8, request.path("stderrBytes").asLong());
                        assertTrue(request.path("outputTruncated").asBoolean());
                        assertEquals("signal_lost",
                                request.path("errorCategory").asString());
                    } else {
                        assertEquals("result-2", request.path("reportId").asString());
                        assertEquals("FAILED", request.path("status").asString());
                        assertEquals(1, request.path("exitCode").asInt());
                        assertFalse(request.has("errorCategory"));
                    }
                    resultReports.incrementAndGet();
                    empty(exchange, reportStatus);
                } else if (path.equals("/api/v1/executions/rules") || path.equals("/api/v1/executions/rules/id")) {
                    var spec=OperationRule.Spec.account(OperationRule.Action.BLOCK,"restart example","example",22,"user");
                    var rule=new OperationRule("id","t","w","n",spec,null,null,"device",null);
                    if(method.equals("PUT") || method.equals("POST")) assertEquals(spec,JSON.readValue(body,OperationRule.Spec.class));
                    if(method.equals("DELETE")) empty(exchange,204);
                    else json(exchange,200,JSON.writeValueAsString(method.equals("GET") && path.endsWith("rules") ? java.util.List.of(rule):rule));
                } else if ("GET".equals(method) && "/api/v1/usage/me".equals(path)) {
                    json(exchange, 200, """
                            {"creditsUsed":8,"creditsLimit":100,"creditsRemaining":92,
                             "period":"current","requests":"42"}
                            """);
                } else if ("DELETE".equals(method)
                        && "/api/v1/devices/device-123".equals(path)) {
                    revocations.incrementAndGet();
                    exchange.sendResponseHeaders(204, -1);
                    exchange.close();
                } else {
                    json(exchange, 404, "{\"error\":\"not_found\"}");
                }
            } catch (AssertionError e) {
                json(exchange, 500, "{\"error\":\"test_assertion\"}");
                throw e;
            } finally {
                exchange.close();
            }
        }

        private void token(HttpExchange exchange, Map<String, String> form) throws IOException {
            if ("refresh_token".equals(form.get("grant_type"))) {
                refreshes.incrementAndGet();
                json(exchange, 200, """
                        {"access_token":"access-rotated","refresh_token":"refresh-rotated",
                         "expires_in":120,"token_type":"DPoP"}
                        """);
                return;
            }
            assertEquals("urn:ietf:params:oauth:grant-type:device_code",
                    form.get("grant_type"));
            if (deviceTokenPolls.incrementAndGet() == 1) {
                json(exchange, 400, "{\"error\":\"authorization_pending\"}");
            } else {
                json(exchange, 200, """
                        {"device_id":"device-123","access_token":"access-initial",
                         "refresh_token":"refresh-initial","expires_in":120,"token_type":"DPoP"}
                        """);
            }
        }

        private static String assessment(String decision) {
            return assessment(decision, null);
        }

        private static String assessment(String decision, String clientRequestId) {
            String requestId = clientRequestId == null ? ""
                    : ",\"clientRequestId\":\"" + clientRequestId + "\"";
            return """
                    {
                      "decision":"%s",
                      "risk":"LOW",
                      "executionId":"exec_123"
                      %s,
                      "creditsUsed":3,
                      "approvalUrl":"%s",
                      "approvalId":"approval-9",
                      "status":"STARTED"
                    }
                    """.formatted(decision,
                    requestId,
                    decision.equals("APPROVAL_REQUIRED") ? "http://localhost/approve" : "");
        }

        private void verifyProof(HttpExchange exchange, String method) {
            String proof = exchange.getRequestHeaders().getFirst("DPoP");
            if (proof == null) {
                return;
            }
            try {
                String[] parts = proof.split("\\.");
                JsonNode header = JSON.readTree(BASE64.decode(parts[0]));
                JsonNode claims = JSON.readTree(BASE64.decode(parts[1]));
                assertEquals("ES256", header.path("alg").asString());
                assertEquals(method, claims.path("htm").asString());
                assertEquals(base + exchange.getRequestURI().getPath(), claims.path("htu").asString());
                assertNotNull(claims.path("jti").asString());

                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                if (authorization != null) {
                    String access = authorization.substring("DPoP ".length());
                    assertEquals(
                            Base64.getUrlEncoder().withoutPadding().encodeToString(
                                    MessageDigest.getInstance("SHA-256").digest(
                                            access.getBytes(StandardCharsets.US_ASCII))),
                            claims.path("ath").asString());
                } else {
                    assertFalse(claims.has("ath"));
                }

                JsonNode jwk = header.path("jwk");
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
                parameters.init(new ECGenParameterSpec("secp256r1"));
                ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
                var point = new ECPoint(new BigInteger(1, BASE64.decode(jwk.path("x").asString())),
                        new BigInteger(1, BASE64.decode(jwk.path("y").asString())));
                var publicKey = KeyFactory.getInstance("EC")
                        .generatePublic(new ECPublicKeySpec(point, spec));
                Signature verifier = Signature.getInstance("SHA256withECDSA");
                verifier.initVerify(publicKey);
                verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
                assertTrue(verifier.verify(joseToDer(BASE64.decode(parts[2]))));
                verifiedDpopProofs.incrementAndGet();
            } catch (Exception e) {
                throw new AssertionError("Invalid DPoP proof", e);
            }
        }

        private static byte[] joseToDer(byte[] jose) {
            byte[] r = unsignedDer(jose, 0);
            byte[] s = unsignedDer(jose, 32);
            int length = 2 + r.length + 2 + s.length;
            byte[] sequence = new byte[2 + length];
            sequence[0] = 0x30;
            sequence[1] = (byte) length;
            int offset = 2;
            sequence[offset++] = 0x02;
            sequence[offset++] = (byte) r.length;
            System.arraycopy(r, 0, sequence, offset, r.length);
            offset += r.length;
            sequence[offset++] = 0x02;
            sequence[offset] = (byte) s.length;
            System.arraycopy(s, 0, sequence, offset + 1, s.length);
            return sequence;
        }

        private static byte[] unsignedDer(byte[] jose, int offset) {
            int start = offset;
            while (start < offset + 31 && jose[start] == 0) {
                start++;
            }
            int length = offset + 32 - start;
            byte[] value = new byte[length + ((jose[start] & 0x80) == 0 ? 0 : 1)];
            System.arraycopy(jose, start, value, value.length - length, length);
            return value;
        }

        private static Map<String, String> form(String body) {
            var values = new LinkedHashMap<String, String>();
            for (String pair : body.split("&")) {
                String[] parts = pair.split("=", 2);
                values.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                        URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
            }
            return values;
        }

        private static void json(HttpExchange exchange, int status, String body)
                throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            Headers headers = exchange.getResponseHeaders();
            headers.set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }

        private static void empty(HttpExchange exchange, int status) throws IOException {
            exchange.sendResponseHeaders(status, -1);
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
