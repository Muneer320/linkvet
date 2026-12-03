# Contributing to LinkVet

LinkVet stays useful if people who have seen a new scam can add a detection without shipping a release of the scanner itself. The rules in [`rules/`](rules/) are YAML. `npm test` runs every rule's examples with no network.

The product name lives in [`brand.json`](brand.json) (`name`, `displayName`, `repository`) and in `package.json` `name` and `bin`. Runtime strings read `brand.json`. Do not hardcode a different name under `src/`.

## Write your first rule in 10 minutes

1. Copy [`rules/ephemeral-callback-host.yaml`](rules/ephemeral-callback-host.yaml) to `rules/your-rule-id.yaml`.
2. Change `id` and `signal` to the same new id. Use lowercase words and dashes.
3. Write one sentence in `description`. Say what the reader should do.
4. Set `applies_to` to the target kinds this text can appear in: `github`, `url`, `npm`, `pypi`, `install`, `social`.
5. Set `weight` from 0 to 100. A single signal at 60 or more is a **BS** verdict on its own. Prefer 20–40 unless the pattern is almost never legitimate.
6. Match a field in `when`. `corpus` is the usual choice. It joins the readme, description, page text, file samples, and install scripts. Flags are only `i`, `m`, and `s`. Node does not accept a JavaScript inline `(?i)` group.
7. Add at least two `tests`: one `expect: match` and one `expect: no_match`. Use a short fake snippet. Do not paste a live credential, a real webhook token, or a working payload.
8. Run `npm test`. Fix the rule until its tests pass.

A rule file looks like this:

```yaml
id: page-wire-transfer-only
signal: page-wire-transfer-only
description: The page demands payment by wire or gift card
applies_to: [url, social]
weight: 40
evidence: The page asks for a wire transfer or a gift card.
when:
  regex:
    field: corpus
    pattern: 'wire transfer only|gift cards? only'
    flags: i
tests:
  - name: gift card demand
    texts:
      pageText: "Pay with gift cards only. Your account is locked."
    expect: match
  - name: ordinary checkout
    texts:
      pageText: "Pay with a credit card or a bank debit."
    expect: no_match
```

Open a pull request with the YAML file and nothing else, unless the README's signal list needs a line. That is a complete contribution.

## What belongs in YAML, and what stays in code

Pattern detections live in YAML so a new phrase does not require a TypeScript change. Numeric and named evidence stays in code, because the sentence has to include a number or a brand: repository age, star sample, lookalike brand, typosquat distance, TLS, RDAP dates, fork drift, and threat-intel hits. Do not add a YAML rule that repeats a builtin signal for the same fact. The score would count it twice.

## Social providers

Public metadata only. A provider implements `SocialProvider` and calls `registerSocialProvider`. It may fetch an oEmbed or other public document. It must not log in, create an account, follow, comment, or read private messages. Instagram has no public oEmbed that this project can use without a token, so the built-in provider only reads URLs that are already in the pasted link.

## Local checks

```bash
npm ci
npm test
npm run lint
npm run build
node dist/cli.js https://github.com/sindresorhus/is
```

Node.js 20 or newer.

## Pull requests

- Keep the diff about one change.
- Tests cover the behavior you touched. New rules carry their own `tests` block.
- Do not add a dependency that executes or unpacks the target.
- Do not commit API keys, evidence packets, or `linkvet-reports/`.

## Good first issues

Ideas that are scoped for a first contribution are listed in [docs/good-first-issues.md](docs/good-first-issues.md). Comment on an issue before you start if one is already open, so two people do not write the same rule.

## Branch protection

See [docs/branch-protection.md](docs/branch-protection.md).
