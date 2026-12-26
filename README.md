# Bouncer

A repo guard that catches a leaked secret before it ships. It runs on a
[Fly.io Sprite](https://fly.io/docs/sprites/) and reaches GitHub through a
**Sprites connector**, so no GitHub token exists anywhere on the machine.

![Bouncer catching a planted Stripe key](demo.gif)

## What it does

Point it at a repository, press one button:

1. It lists the repository tree and reads the text files through the connector.
2. It matches each file against rules for the secrets that actually leak:
   Stripe live keys, AWS access key ids, GitHub tokens, Slack tokens, Google API
   keys, private key blocks, and Postgres URLs with a password in them.
3. It opens a GitHub issue naming the file, the line, the redacted value, and
   what to rotate.

The point is not the scanner, it is where the credential lives. The Sprite has
no GitHub token: every call goes to `http://sprite.internal/v1/gateway/github/…`
and the gateway holds the credential, so code the agent runs, or a prompt that
tricks it, cannot read the token out.

## Run it

On a Sprite with the GitHub connector granted:

```sh
fly sprites create bouncer
fly sprites services register http --port 8080 --cwd /home/sprite \
  --restart always --cmd "python3 /home/sprite/bouncer.py"
fly sprites config update bouncer --url-auth public
```

`GITHUB_GATEWAY` overrides the connector gateway path (default: the one this
Sprite was granted). `BOUNCER_MAX_FILES` and `BOUNCER_MAX_BYTES` cap the work.

## Endpoints

- `GET /` the page
- `POST /scan` with `{"repo": "owner/name"}`: scan, open an issue, return findings
- `GET /healthz`

## Limits, honestly

- It reads the default branch only, and only the first `BOUNCER_MAX_FILES` text
  files, so it is a fast guard for a repo, not a full history scan.
- The rules are pattern-based. It will miss a secret that does not look like one,
  and it can flag a well-known placeholder; the issue says what to rotate so a
  human decides.
- It needs the connector granted to the Sprite's name prefix.

Built for Fly.io Hack-mas 2026.
