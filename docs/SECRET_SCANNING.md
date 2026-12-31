# Secret scanning

One detection core, `backend/app/secretscan/`, serves three consumers: CodeGuard's `secrets` engine, the repository scan and git-history analysis. It runs entirely offline. It never tests whether a credential works and never stores a secret value; findings carry the credential class, location, length and a short salted fingerprint.

## Rules

Rules live in `backend/app/secretscan/rules.toml` (about 100 of them). A rule is:

```toml
[[rules]]
id = "huggingface-token"
description = "Hugging Face access token"
regex = '''\b(hf_[A-Za-z]{34})\b'''   # capture group 1 is the secret
keywords = ["hf_"]                     # lowercase substrings; a rule runs only where one appears
confidence = "probable"                # or "potential" when the format is not fully documented
reference = "https://huggingface.co/docs/hub/security-tokens"
```

Optional fields: `secret_group`, `entropy`, `path` (restrict to matching file paths), `allow` (regexes that exempt a value), `stop_words`, `severity`, `validator`, `legacy_id`, `multiline`. The loader rejects unknown fields, bad regexes, duplicate ids and unknown validators with an error naming the rule and field.

To add a rule, add it to `rules.toml` and add its vectors to a file in `backend/tests/secretscan_vectors/`: at least one positive and two negative lines, all synthetic. The test suite also runs every regex against hostile 100,000-character lines and fails any rule that takes more than half a second.

Coverage: AWS, GitHub, GitLab, Slack, Stripe, Square, Google, Firebase, Azure, Twilio, SendGrid, Mailgun, Mailchimp, Telegram, Discord, npm, PyPI, RubyGems, Docker Hub, CircleCI, Buildkite, HashiCorp, DigitalOcean, Heroku, Databricks, Datadog, New Relic, Sentry, Okta, Cloudflare, Fastly, Grafana, Linear, Postman, Notion, Pulumi, Shopify, Atlassian, OpenAI, Anthropic, Hugging Face and others, private key blocks (header only, or the whole block), age keys, JWTs, database and basic-auth URLs, and context rules for passwords, API keys, signing secrets, SMTP credentials and credentials passed to client APIs.

## What is not a finding

Placeholders (`changeme`, `${TOKEN}`, `<your-token>`, `os.environ[...]`), values dominated by one repeated character (`AKIAXXXXXXXXXXXXXXXX`), values containing `EXAMPLE` (the published AWS example keys), purely numeric values under ten digits, and public keys and certificates. Findings in test, fixture, example and documentation paths are downgraded to low severity and `needs_review`, not dropped.

## Decoding

Base64, hex and percent-encoded runs that decode to mostly printable UTF-8 are scanned again, to a depth of two, and reported at the line of the encoded text (`decoded_via` records how). Limits: segments up to 64 KiB, 64 KiB of decoded text per file, 20 per line. A run that does not decode to text is rejected from a 64-character sample before it counts against the budget. When a file exceeds the budget the engine says so in its warnings.

## Offline validators

GitHub and npm tokens end in a base62 CRC32 of the preceding 30 characters; JWTs must have JSON header and payload; AWS key ids use the base32 alphabet. `valid` raises a `potential` finding to `probable`; `invalid` demotes it to `needs_review`. A check that does not apply changes nothing. A failed check never removes a finding. The checksum scheme comes from the providers' public descriptions and could not be confirmed against a live token offline.

## Ignoring findings

- `.gitleaksignore`: `path:rule-id:line` and `commit:path:rule-id:line`.
- `.kavachignore`: the same, plus `path:rule-id` for a whole file and path globs such as `vendor/**`.
- An inline `kavach:allow` or `gitleaks:allow` comment silences only its own line.

A malformed line is reported in the engine warnings and ignored. A glob made only of wildcards is refused. A line entry without a commit applies to the working tree only; history findings need a commit-scoped entry. The number of suppressed findings is reported.

## Git history

History analysis uses the same core on each commit's added lines, so a key committed and deleted later is still found, with its commit and file line. `git_history_since` (CodeGuard parameter) limits the log to commits not reachable from a branch, tag or commit; the value is validated and never passed to git as an option.

## Measured

- Seeded benchmark (about 40 planted secrets, 25 decoys): recall 100%, precision 97.7% on seeds 1 and 2.
- The product's own source (`backend/app`, `frontend/src`) scans clean; seven intentional fixture lines carry a `kavach:allow` marker.
- Speed: 111 MB in 50,000 files in about 41 seconds for the secrets engine. The shared inventory walk before it costs about 15 ms per file on a developer laptop and dominates on very large trees.

## Never done

No liveness verification of credentials, no secret values in findings, logs, exceptions or benchmark output, no network access.
