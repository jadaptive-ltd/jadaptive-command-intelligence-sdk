# Jadaptive Command Intelligence SDK

Open-source Java 17 SDK for the Jadaptive Command Intelligence API. The module is
`com.jadaptive.commandintelligence.sdk` and the Maven coordinates are:

Repository: [github.com/jadaptive-ltd/jadaptive-command-intelligence-sdk](https://github.com/jadaptive-ltd/jadaptive-command-intelligence-sdk)

```xml
<dependency>
  <groupId>com.jadaptive</groupId>
  <artifactId>command-intelligence-sdk</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

## Preview status

This SDK is a review preview. It requires a compatible Command Intelligence
service with standalone subscriptions enabled. No release is available from
Maven Central yet.

The SDK uses the public device client `jci-sdk`, scope `commands:assess`, and
`https://api.jadaptive.ai` by default. It assesses commands and **never executes
them**. DPoP proofs use an application-owned P-256 key; access and refresh tokens
are rotated and stored through `CredentialStore`.

## Device activation

Use an OS keychain-backed `CredentialStore` in production. A protected, owner-only
JSON store is available for constrained environments:

```java
import com.jadaptive.commandintelligence.sdk.*;
import java.awt.Desktop;
import java.net.URI;
import java.nio.file.Path;

var store = new FileCredentialStore(
        Path.of(System.getProperty("user.home"), ".config", "my-app", "command-intelligence.json"));

try (var client = CommandIntelligenceClient.builder()
        .credentialStore(store)
        .deviceName("My terminal application")
        .build()) {
    client.activate(activation -> {
        System.out.println("Device code: " + activation.userCode());
        activation.redirect(uri -> {
            try {
                Desktop.getDesktop().browse(uri);
            } catch (Exception ex) {
                throw new IllegalStateException("Open this URL: " + uri, ex);
            }
        });
    });

    System.out.println(client.status());
}
```

The verification URI is accepted only when it is on the configured server origin
and uses `/device/verify?user_code=...`. Device polling handles
`authorization_pending` and `slow_down`, and honors the advertised expiry.

## Assess a command

```java
var request = new AssessmentRequest(
        "git status",
        "terminal-session-1",
        new AssessmentContext("macOS", "zsh", "/work/project", false),
        20);

AssessmentResult result = client.assess(request);
if (result.decision() == Decision.INSPECTION_REQUIRED) {
    var material = new InspectionContext(
            "/work/project",
            Map.of(),
            Map.of(),
            Map.of(),
            Map.of());
    result = client.inspect(result.executionId(), material);
}

if (result.allowed()) {
    System.out.println("Policy allows this command.");
} else if (result.decision() == Decision.APPROVAL_REQUIRED) {
    System.out.println("Approve at " + result.approvalUrl());
    result = client.awaitApproval(result.started().orElseThrow());
}
```

For an idempotent retry, supply the same stable request identifier to both
attempts:

```java
AssessmentResult result = client.assess(request, "assessment-request-42");
result = client.inspect(result.executionId(), material, "inspection-request-42");
```

Methods return a `Decision.UNRESOLVED` result for an unrecognized decision, risk,
or mismatched request identifier. `ALLOW` requires a valid execution identifier.
Inspection and approval responses must identify the requested execution; approval
polling also validates `approvalId` when the service supplied one. A successful
policy response authorizes assessment semantics only and never causes this SDK to
execute a command.

Only send inspection material the user has approved. Approval polling is bounded;
an expiry throws `ApprovalTimeoutException` and fails closed. A returned
`Decision.ALLOW` is a policy result, not an instruction to execute.

## Execution reporting

Applications that execute an allowed command can report observations without
including command output:

```java
import java.time.Instant;

var startedAt = Instant.parse("2026-12-27T12:00:00Z");
client.reportExecutionStarted(
        result.executionId(),
        new ExecutionStartedReport("report-start-1", startedAt));

client.reportExecutionResult(
        result.executionId(),
        new ExecutionResultReport(
                "report-result-1",
                ExecutionResultStatus.SUCCEEDED,
                startedAt,
                Instant.parse("2026-12-27T12:00:01.250Z"),
                1250,
                0,
                true,
                128,
                0,
                false));
```

The request types serialize instants as ISO-8601 strings. The started endpoint
uses `POST /api/v1/executions/{executionId}/started`; the result endpoint uses
`POST /api/v1/executions/{executionId}/result`. Both are DPoP-authenticated, accept
no command output, and require HTTP `202`. Their response bodies are ignored.
Use a stable report ID when retrying a report.

## Status, usage, and revocation

```java
ClientStatus status = client.status();
Usage usage = client.usage();
client.revoke();
```

## Safety and storage

- Credentials, access tokens, refresh tokens, and private keys are never included
  in `toString()` or exception messages.
- `CredentialStore` is public and can adapt a platform keychain or vault.
- Non-success responses are summarized by operation and status code; response
  bodies are not logged.
- Unknown decisions fail closed as `Decision.UNRESOLVED`; only `ALLOW` is allowed.
- Request bodies remain available to the service for its documented assessment
  purpose. Avoid submitting secrets or sensitive data as command text or inspection
  context.

For a loopback or test deployment, configure `server(URI)`. OAuth endpoint paths
can be overridden with `deviceAuthorizationPath`, `tokenPath`, and
`revocationPath`.

API and network failures throw `CommandIntelligenceException`, an `IOException`
subclass carrying a safe operation summary and HTTP status where available.
Invalid local arguments throw `IllegalArgumentException` or `NullPointerException`.
Activation and approval polling can throw `InterruptedException`;
`ActivationTimeoutException` and `ApprovalTimeoutException` indicate bounded
polling expiry. Exception messages, credential `toString()` values, and logged
response summaries never contain credentials or request/response bodies.

Build the SDK with:

```bash
mvn clean install
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Command Bridge operation rules

Use a client authenticated with a registered jcb-node credential store. Only expose these methods to administrators. A GLOBAL rule covers the current workspace. NODE and SSH_ACCOUNT are local to the authenticated installation.

```java
var spec = OperationRule.Spec.account(OperationRule.Action.BLOCK,
    "systemctl restart api", "prod.example.org", 22, "deploy");
var rule = client.createOperationRule(spec);
var effective = client.listOperationRules();
var saved = client.getOperationRule(rule.id());
client.replaceOperationRule(saved.id(), OperationRule.Spec.node(
    OperationRule.Action.BLOCK, saved.spec().command()));
client.revokeOperationRule(saved.id());
```

Use Action.ALLOW for a predefined approval. Commands match exactly. A block wins over an approval. Predefined approvals only match executions without inspection evidence. The convenience factories assume an empty privilege chain and either shell mode. Use the full Spec constructor to constrain these. Rule text persists until revoked.
