# ADR 0003: Optional provider-independent AI boundary

- Status: accepted
- Date: 2026-12-12

## Context

Users need optional migration assistance without making a vendor, API key, internet connection or model a prerequisite for cryptographic discovery.

## Decision

Define a small asynchronous `ModelProvider` trait inside `qg-ai`. Implement native adapters for OpenAI-compatible chat completions, Anthropic Messages and Gemini generateContent. Ollama, vLLM, DeepSeek and OpenRouter are reached through compatible endpoints. The provider is configurable; no model ID is hardcoded.

Compile AI behind the `ai` feature and disable it at runtime by default. Send only normalized findings and sanitized evidence. Require structured JSON, validate finding IDs, reject secrets and malformed output. Do not implement provider fallback.

## Consequences

- No LiteLLM proxy or vendor SDK is required.
- AI can be removed from privacy-sensitive builds.
- Provider API changes require adapter updates and mocked tests.
- Live provider behavior is not guaranteed by unit tests; vendor integrations need explicit live validation.
- Source-code transmission is not implemented in v0.1, reducing utility but also egress risk.
