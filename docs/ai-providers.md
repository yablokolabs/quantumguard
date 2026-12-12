# AI providers

QuantumGuard's AI layer is optional, provider-independent and disabled by default. It sends normalized findings and sanitized evidence, never a source tree. It has no dependency on LiteLLM, LangChain, a vector database or a vendor SDK.

## Supported adapters

| Provider | Adapter | Default endpoint | Credential |
| --- | --- | --- | --- |
| OpenAI | OpenAI-compatible chat completions | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| Anthropic | Messages API | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` |
| Gemini | `generateContent` | `https://generativelanguage.googleapis.com` | `GEMINI_API_KEY` |
| DeepSeek | OpenAI-compatible | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` |
| OpenRouter | OpenAI-compatible | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| Ollama | OpenAI-compatible | `http://127.0.0.1:11434/v1` | none by default |
| vLLM | OpenAI-compatible | `http://127.0.0.1:8000/v1` | `VLLM_API_KEY` when configured |
| Custom | OpenAI-compatible | must be supplied | `CUSTOM_API_KEY` optional |

Model IDs are user-selected and never hardcoded. Endpoints and base URLs are configurable. Provider IDs can be listed with:

```bash
quantumguard providers list
quantumguard providers list --format json
```

## Configuration

```toml
[ai]
enabled = true
provider = "openai"
model = "your-model-id"
# base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
timeout_seconds = 60
max_output_tokens = 4096
max_requests = 20
max_retries = 1
```

The command still requires an explicit `advise` invocation:

```bash
quantumguard advise scan.json --provider openai --model your-model-id -o advice.json
```

For a local model:

```bash
quantumguard advise scan.json \
  --provider ollama \
  --model your-local-model \
  --base-url http://127.0.0.1:11434/v1
```

No provider fallback exists. If the selected provider fails, advice fails with exit code 2; the original scan remains valid and unchanged.

## Request boundary

The request is `quantumguard.advice-prompt/v1` and contains:

- target name and policy version;
- at most 200 normalized findings;
- finding ID, algorithm/display name/family, purpose, asset type, relative path and line;
- quantum/classical assessment, migration priority, candidates and standards;
- detection confidence;
- redacted, length-bounded evidence;
- explicit truncation and limitation notices.

It does not contain the repository tree, complete source files, private keys, credentials, account identities, file contents beyond the bounded evidence field, or prior conversation. Full source-code sharing is not implemented in v0.1.

## Response validation

The model must return strict JSON with `summary`, `recommendations` and `limitations`. Recommendations require an existing `finding_id`, nonempty recommendation/rationale and `low|medium|high` confidence. The parser rejects:

- invalid JSON or unknown fields;
- nonexistent finding IDs;
- duplicate recommendations;
- malformed or oversized fields;
- private-key material;
- responses over 100,000 bytes.

The result is written as `quantumguard.advice/v1`. It is advisory and cannot modify deterministic findings. It is not a certification, compliance attestation or guarantee.

## Retries, timeouts and budgets

- Request timeout is bounded (1–600 seconds).
- Maximum output tokens are bounded.
- Retries are bounded to five and apply only to timeouts/connection failures and HTTP 429/5xx.
- One batched request is made per `advise` invocation. `max_requests` is validated; source-code fan-out or multi-request agent loops are not implemented.
- There is no fallback to another provider.

## Testing status

Adapter request construction, response parsing, malformed output, unknown finding IDs, redaction, retryability and configuration are covered by unit tests with mocked providers. CI makes no live vendor calls. No credentials were available in this environment, so **live calls to OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, Ollama, vLLM or custom endpoints have not been verified**. Vendor APIs and compatible-endpoint behavior can change; validate against your selected endpoint before relying on it.

## Security

Model output is untrusted. It is not executed, not used as a shell or filesystem instruction and not merged into scan findings. Repository evidence is delimited as data in the prompt, but prompt influence cannot be eliminated. Use a local endpoint for sensitive metadata.
