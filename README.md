# Codex Filter

**A local, policy-driven privacy gateway for AI coding agents.**

AI coding agents can send more than the text a developer types. A model request
may also contain source code, configuration, terminal output, logs, tool
results, or earlier conversation context. That context makes agents useful, but
it can also contain credentials, personal data, internal infrastructure details,
and proprietary code.

Codex Filter is intended to sit between a supported coding agent and its model
provider. It inspects outbound model requests locally, detects sensitive
information, applies explicit policy, and either allows, transforms, requests
approval for, or blocks the request before it leaves the controlled environment.

```text
Coding agent
    |
    | prompt + source code + tool output + conversation context
    v
Codex Filter
    |
    |-- Extract content and retain its provenance
    |-- Detect sensitive information
    |-- Apply privacy policy
    |-- Replace, redact, require approval, or block
    |-- Re-scan the final payload
    v
Model provider
```

## Current source-aware library API

The library can run deterministic detection, bounded JS/TS cross-file credential
analysis, local semantic classification, built-in policy, exact replacement
verification, and a final scan. Agent interception and upstream forwarding are
not implemented yet.

Supply explicit file bindings when the caller knows which outgoing strings
contain source files:

```python
from codex_filter.detection import build_default_pipeline
from codex_filter.enforcement import PrivacyEnforcer
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.semantic.ollama import OllamaSemanticClassifier
from codex_filter.sources import SourceBinding

payload: JsonValue = {
    "files": [
        'export const THIS = "opaque-example-value";',
        'import { THIS } from "./config"; connect({ password: THIS });',
    ]
}
enforcer = PrivacyEnforcer(build_default_pipeline(OllamaSemanticClassifier()))
result = enforcer.enforce(
    payload,
    source_bindings=(
        SourceBinding("src/config.ts", "/files/0"),
        SourceBinding("src/database.ts", "/files/1"),
    ),
)
# A caller may forward result.payload only when result.can_forward is true.
# Otherwise inspect result.block_reason and the safe detection metadata.
```

The cross-file pass links direct named imports to immutable string literals used
in credential properties or member assignments. Its findings enter the same
policy and sanitization path as other detectors. Local shadows are distinguished
from imports. Aliases of values, function-return flows, mutable initializers,
re-exports, external packages, and unsupported module resolution remain outside
this first tracing scope and can block source-aware requests. Import/export name
aliases and directly resolvable relative modules are supported.

Bindings can identify embedded code using character offsets. Enforcement rebases
their boundaries after verified replacements and runs source-aware analysis
again. Boundary-crossing edits, unresolved analysis, invalid metadata, and
exceeded limits block forwarding. Other request strings remain in ordinary
detection. Without bindings, enforcement performs text-fragment detection and
does not claim cross-file protection. Re-scanning cannot prove that all unknown
secrets have been detected.

## Core objective

Codex Filter's core objective is:

> Prevent organization-defined sensitive information from leaving a
> developer's environment through supported AI coding-agent model traffic,
> while preserving enough technical context for the agent to remain useful.

This is a narrower and more defensible goal than claiming to prevent every form
of data leakage. Codex Filter can enforce policy only on traffic and data paths
that are actually routed through it.

## Why this project exists

Traditional secret scanners primarily inspect repositories. General-purpose
LLM gateways primarily focus on routing, access, cost, and observability. Coding
agents create a different problem: they dynamically assemble model context from
files, commands, logs, tools, and conversations.

Codex Filter focuses on that live outbound context. Its intended differentiator
is not simply finding an API key. It is detecting sensitive information with
useful provenance and transforming it without unnecessarily destroying the
engineering context needed to complete a task.

For example, blindly replacing this entire value:

```text
postgresql://admin:secret@payments-db.internal:5432/customer_prod
```

with `[REDACTED]` removes details that may be necessary for debugging. A
context-preserving transformation could instead produce:

```text
postgresql://<DB_USER_1>:<DB_PASSWORD_1>@<INTERNAL_HOST_1>:5432/<DB_NAME_1>
```

Stable placeholders preserve relationships inside a session while the original
values remain local.

## Detection is layered, not regex-only

There is no single technique that can reliably detect every kind of sensitive
information. Codex Filter is designed as an ensemble of specialized detectors.

```text
Request payload
      |
      v
Structured extraction + provenance
      |
      +--> Signatures and known formats
      +--> Structural parsers and validators
      +--> Entropy and randomness analysis
      +--> File, field, and syntax context
      +--> Local PII recognition
      +--> Code-aware analysis
      |
      v
Normalized findings
```

Detection has three conceptual stages:

1. **Candidate generation** finds values worth inspecting using signatures,
   tokenization, structured parsing, AST traversal, or field-name matching.
2. **Validation** tests candidates using decoding, checksums, cryptographic
   parsing, URI parsing, length checks, and format-specific rules.
3. **Contextual classification** considers the field name, file path, syntax,
   surrounding text, source, entropy, and known false-positive formats.

Regex is useful for candidate discovery, especially when a provider publishes a
recognizable token format. It is not treated as proof that a value is sensitive.

### Planned built-in detector families

| Sensitive content | Primary detection approach |
| --- | --- |
| Known API and cloud keys | Prefix/signature matching plus format validation |
| JWTs | Candidate discovery plus Base64URL and JSON structural decoding |
| Private keys | PEM boundary discovery plus cryptographic parsing |
| Password and secret fields | Structured parsing plus normalized field-name context |
| Database credentials | URI parsing and credential-component inspection |
| Unknown random secrets | Entropy, length, context, and known-format suppression |
| Email and phone data | Candidate patterns plus locale-aware validation |
| Payment-card-like data | Candidate patterns plus checksum validation |
| Names and locations | Optional local named-entity recognition |
| Hardcoded code secrets | Syntax-tree analysis plus the secret detectors above |
| Proprietary business logic | Repository classification and, later, optional local semantic analysis |

### Limits of automatic detection

Some values are impossible to classify reliably from their contents alone. A
random identifier, checksum, and random secret may have identical statistical
properties. Context can improve the decision, but it cannot eliminate this
fundamental ambiguity.

Likewise, no generic detector can automatically know every piece of proprietary
business logic. Organization-specific classification and repository context are
necessary for those cases.

### Position on LLM-based detection

A remote LLM is not planned as the core detection mechanism. Sending potentially
sensitive content to another remote model to decide whether it is safe to send
would create a circular security problem, additional latency, nondeterministic
behavior, and another external dependency.

The initial detector will use deterministic analysis and targeted local ML where
it provides measurable value, such as free-form PII recognition. An optional
local semantic model may be explored later for ambiguous content. Model output
would remain one risk signal rather than the sole authority for high-confidence
security decisions.

## Findings, policy, and enforcement are separate

The detection engine reports what it found. Policy determines how the finding
must be handled.

```text
Detector:
  "A structurally valid JWT was found in tool output from .env."

Policy:
  "Access tokens from environment files must not leave the machine."

Enforcement:
  "Block the request."
```

A normalized finding is expected to contain information such as:

```json
{
  "category": "access_token",
  "detector": "jwt_v1",
  "confidence": 0.98,
  "location": {
    "json_pointer": "/input/3/output",
    "file_path": ".env",
    "start": 42,
    "end": 196
  },
  "evidence": [
    "three_segment_token",
    "valid_base64url_header",
    "valid_json_payload",
    "authorization_context"
  ]
}
```

Raw sensitive values should not be copied into finding metadata or ordinary
logs.

## Policy model

Codex Filter is expected to ship with secure built-in defaults. Organizations
can then add stricter rules for their repositories, data classifications, and
operating environment.

The initial policy interface will be a validated, versioned YAML file. A future
enterprise control plane may distribute signed policy bundles, but the policy
language and evaluation semantics should be proven before building a dashboard.

An illustrative policy may look like this:

```yaml
version: "1"

defaults:
  mode: enforce
  unknown_action: warn

rules:
  - id: block-private-keys
    match:
      categories:
        - private_key
    action: block

  - id: replace-access-tokens
    match:
      categories:
        - access_token
        - jwt
      minimum_confidence: 0.90
    action: replace

  - id: protect-production-config
    match:
      paths:
        include:
          - ".env.production"
          - "config/production/**"
    action: block

  - id: review-payment-code
    match:
      paths:
        include:
          - "src/payments/**"
    action: require_approval
```

Planned actions are:

| Action | Intended behavior |
| --- | --- |
| `allow` | Forward unchanged and record the decision |
| `warn` | Notify the user and allow the request |
| `replace` | Substitute a stable, typed placeholder |
| `redact` | Remove or mask the sensitive portion |
| `require_approval` | Pause for an authorized decision |
| `block` | Reject the request before forwarding |

Policies must resolve conflicts deterministically. Mandatory organization rules
must not be silently weakened by repository or developer configuration.

Organizations may eventually define custom recognizers for proprietary
identifiers, project names, or data formats. Custom detection and enforcement
remain separate: a recognizer assigns a category, and a policy decides what that
category means operationally.

## Proposed request pipeline

```text
1. Receive a supported model request
2. Walk the payload and extract text-bearing content
3. Preserve source metadata and exact payload locations
4. Run applicable detectors
5. Normalize, deduplicate, and merge overlapping findings
6. Evaluate findings against the active policy
7. Allow, transform, request approval for, or block the request
8. Re-scan the transformed payload
9. Forward only when final validation succeeds
10. Emit a safe, explainable audit event
```

The final re-scan is a security boundary. A malformed payload, offset error, or
failed replacement must not silently forward the original value.

## Proposed architecture

```text
src/codex_filter/
|
|-- proxy/          Request handling, upstream forwarding, and streaming
|-- extraction/     Payload walking, content fragments, and provenance
|-- detection/      Detector interface, detector packs, and findings
|-- parsing/        Structured formats, URLs, credentials, and source syntax
|-- aggregation/    Deduplication, overlap handling, and evidence merging
|-- policy/         Loading, validation, matching, and conflict resolution
|-- sanitization/   Redaction, replacement, and session-local placeholders
|-- validation/     Final re-scan and fail-closed checks
|-- audit/          Safe decision metadata without raw secret storage
`-- cli/            Initialization, policy validation, testing, and explanation
```

The exact layout may change during the first vertical slice. Module boundaries
should follow proven responsibilities rather than preserve an early diagram.

## Initial vertical slice

The first milestone is deliberately small:

> Given a supported model request containing a credential in a prompt, source
> fragment, or tool output, identify its exact location, apply a policy, remove
> or block it, verify that the original value is absent, and prove that it never
> reaches a simulated upstream endpoint.

That milestone requires:

- Recursive request extraction with JSON Pointer provenance
- A common detector interface and finding schema
- One high-confidence credential detector
- A minimal validated policy format
- `allow`, `replace`, and `block` actions
- Stable session-local placeholders
- Final payload re-scanning
- Integration tests against a simulated upstream service
- Audit events that contain no raw secrets

Proving this complete path is more valuable than building many disconnected
detectors that have not demonstrated end-to-end protection.

## Roadmap

### Phase 1: High-confidence secret protection

- Request extraction and provenance
- Known API keys and cloud credentials
- JWT and private-key validation
- Database URL parsing
- Policy evaluation and final validation

### Phase 2: Structured and contextual detection

- `.env`, JSON, YAML, TOML, URL, and HTTP parsing
- Entropy-based generic secret detection
- Field-name, path, and source-context scoring
- False-positive suppression for fixtures and documented placeholders

### Phase 3: PII and code awareness

- Deterministic PII recognizers and validators
- Optional local named-entity recognition
- Tree-sitter-based source analysis
- Language-aware hardcoded-secret detection

### Phase 4: Enterprise enforcement

- Signed, centrally distributed policy bundles
- Identity, role-based access, and approval workflows
- Versioned exceptions and audit integrations
- Additional agent and provider protocols
- Deployment controls that reduce gateway bypass

### Phase 5: Semantic privacy research

- Local classification of ambiguous confidential content
- Context-preserving transformations for proprietary code
- Security-versus-utility benchmarking
- Explicit uncertainty and human review instead of silent model authority

## Threat-model boundary

The intended initial guarantee is:

> Codex Filter inspects and enforces local privacy policy on supported model
> requests that are routed through its gateway.

By itself, a model-request proxy does **not** control:

- Direct connections that bypass the gateway
- Shell commands or arbitrary outbound network requests
- Browser traffic
- MCP servers and other tool-specific channels
- Git pushes, telemetry, or crash reporting
- Unsupported model protocols
- Data transmitted before Codex Filter is enabled

Stronger enterprise guarantees require deployment controls such as enforced
agent configuration, outbound network restrictions, filesystem permissions,
and governance for additional tools and integrations.

## Security principles

- Detection and enforcement should run locally by default.
- The gateway must not persist raw secrets in normal logs.
- Invalid mandatory policy should fail closed, not disable protection.
- Transformed payloads must be re-scanned before transmission.
- Every decision should be explainable and tied to a policy version.
- Custom patterns must be resource-bounded to prevent regex denial of service.
- Policy updates should be authenticated, versioned, and atomic.
- Upstream destinations should be explicitly constrained.
- Security claims must match the channels the system actually controls.

Codex Filter will process highly sensitive material. It should be treated as a
security-critical component and independently reviewed before production use.

## Measuring success

The project should be evaluated on both protection and developer usefulness:

- Sensitive-data recall
- False-positive rate
- Leakage rate after transformation
- Coding-task completion rate after transformation
- Added request latency
- Percentage of requests blocked or sent for approval
- Detector and policy decision explainability
- Coverage of supported request fields and transmission paths

A synthetic benchmark should include repositories, logs, tool outputs, known
secrets, unknown random values, PII, placeholders, test fixtures, and
context-dependent code. A detector is not production-ready merely because it
performs well on a collection of regex examples.

## Project status

Codex Filter is not yet ready for production use. The immediate work is to
implement and test the first end-to-end vertical slice described above.

Early contributions should prioritize:

- Threat-model clarity
- Detector accuracy and validation
- Provenance-preserving extraction
- Safe transformation behavior
- Adversarial and false-positive test cases
- Reproducible security and utility measurements

## Contributing

Contribution guidelines will be added after the initial package structure,
development environment, and test strategy are established. Until then, design
discussions should include concrete examples, expected findings, false-positive
cases, and the security guarantee being affected.

## License

No license has been selected yet. Until a license file is added, standard
copyright restrictions apply.
