# Hooking otpsieve up to your mail

otpsieve itself only turns an email into a code. Getting the email to it is up to you. Here are
the common routes.

**Install** (until it is on PyPI):

```console
$ uv tool install git+https://github.com/saphid/otpsieve      # or: pipx install git+https://…
```

## Any IMAP account (Gmail, Fastmail, iCloud, Yahoo, …)

`otpsieve imap` logs in read-only over TLS, looks at recent mail newest-first, and prints the
newest code. It reads with `BODY.PEEK`, so messages stay unread. The password always comes from
`OTPSIEVE_IMAP_PASSWORD`, never from the command line. Use an **app password**, not your real one.

```console
$ export OTPSIEVE_IMAP_PASSWORD='app-password-here'
$ otpsieve imap imaps://you@gmail.com@gmail --since 10m --raw               # newest code from the last 10 minutes
$ otpsieve imap imaps://you@fastmail.com@fastmail --wait 120 --from github.com --raw   # wait up to 2 min for GitHub's
```

Host shortcuts:

| provider | shortcut | IMAP host | app password |
|---|---|---|---|
| Gmail / Google Workspace | `gmail` | imap.gmail.com | needs 2-Step Verification, then Google Account → Security → App passwords |
| Fastmail | `fastmail` | imap.fastmail.com | Settings → Privacy & Security → Manage app passwords (choose IMAP) |
| iCloud Mail | `icloud` | imap.mail.me.com | account.apple.com → Sign-In and Security → App-Specific Passwords; the user is your full @icloud.com address |
| Yahoo | `yahoo` | imap.mail.yahoo.com | Account security → Generate app password |
| Outlook.com / Microsoft 365 | `outlook` | outlook.office365.com | Microsoft has switched off password sign-in for IMAP. Use the Apple Mail route, or fetch with your own OAuth client and pipe messages in |

A folder goes after the host: `imaps://you@fastmail.com@fastmail/Verification`. If you file codes
with a rule, that's quicker.

## Apple Mail (macOS)

A Mail rule can hand each new message to otpsieve and put the code on your clipboard.
`examples/apple-mail-rule.applescript` does this. Save it to `~/Library/Application Scripts/com.apple.mail/`,
then create a rule (Mail → Settings → Rules) with the action "Run AppleScript".

Apple Mail also stores everything locally as `.emlx`, so you can point otpsieve straight at it:

```console
$ otpsieve audit ~/Library/Mail/V10 --since 30d
```

(This example isn't run in CI.)

## Gmail API instead of IMAP

If you already have a Gmail API client, ask for the message in `format=raw`, base64url-decode it,
and pass the bytes to `extract_eml`:

```python
import base64
from otpsieve import extract_eml

data = gmail.users().messages().get(userId="me", id=msg_id, format="raw").execute()["raw"]
raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))  # the API leaves out the padding
print(extract_eml(raw).code)
```

## An exported mailbox

Gmail Takeout and Thunderbird give you an `.mbox`. Maildir directories and folders of `.eml`
files work too:

```console
$ otpsieve audit ~/Downloads/Takeout/Mail/All\ mail\ Including\ Spam\ and\ Trash.mbox --since 365d
```

## AI agents (MCP)

`otpsieve mcp` is an MCP server over stdio. It always offers `extract_code` (an email in, a code or
null out). With `OTPSIEVE_IMAP_URL` and `OTPSIEVE_IMAP_PASSWORD` set it also offers `latest_code`,
which waits for a code to land in that mailbox.

For repeated calls, keep one MCP session open so you pay the startup cost once. If you already
have the subject and body, pass them directly to `extract_code` to skip MIME parsing. Pass `eml`
when you need the server to check the HTML alternative for a missing code or link.

**Claude Code**

```console
$ claude mcp add otpsieve -- otpsieve mcp
$ claude mcp add otpsieve -e OTPSIEVE_IMAP_URL=imaps://you@fastmail.com@fastmail -e OTPSIEVE_IMAP_PASSWORD=… -- otpsieve mcp
```

**Claude Desktop, Cursor and other JSON configs**

```json
{
  "mcpServers": {
    "otpsieve": {
      "command": "otpsieve",
      "args": ["mcp"],
      "env": {"OTPSIEVE_IMAP_URL": "imaps://you@gmail.com@gmail", "OTPSIEVE_IMAP_PASSWORD": "app-password"}
    }
  }
}
```

**Codex (`~/.codex/config.toml`)**

```toml
[mcp_servers.otpsieve]
command = "otpsieve"
args = ["mcp"]
```

## Anything else (HTTP)

```console
$ otpsieve serve --port 8765        # localhost only; set OTPSIEVE_TOKEN to require a bearer token
$ curl -s --data-binary @message.eml -H 'Content-Type: message/rfc822' localhost:8765/extract
{"code": "482913", "raw_code": "482913", "confidence": "high", "auth_context": true, "links": []}
$ curl -s -d '{"subject": "Your code", "body": "Your code is 482913"}' -H 'Content-Type: application/json' localhost:8765/extract
```

Use this from a Zapier, n8n or Make webhook, a mail server's pipe filter, or any language without
a Python binding. The server stores and logs nothing.
