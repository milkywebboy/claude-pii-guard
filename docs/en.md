# PII Guard for Codex and Claude Code

[Interactive demo](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=en#demo) · [日本語](../README.md) · [Releases](https://github.com/milkywebboy/pii-guard-jp/releases) · [Report an issue](https://github.com/milkywebboy/pii-guard-jp/issues)

PII Guard checks the text you submit to Codex or Claude Code on your computer. When it detects a blocking match, it stops the prompt, reports what it found and, where supported, copies a masked version to your clipboard. Replace the original text, review the result and send it yourself.

[![Illustration of local masking for email, phone and postal details](../assets/prompt-check.png)](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=en#demo)

For example, a registered client alias can appear in a request like `Review the quote for Kakuu.` After a match, the masked text reads `Review the quote for [client name removed].` For multiple clients, the same client keeps the same number across mentions.

## Before you install

The [hook](../scripts/pii_guard.py) reads your submitted prompts. Review it and the [launcher](../scripts/run.sh) first. The scanner uses the Python standard library and does not make network requests. You need Python 3.8 or newer. Windows coverage is limited to CI checks.

### Codex

For Codex CLI 0.157 or later, run in your terminal.

```sh
codex plugin marketplace add milkywebboy/pii-guard-jp
codex plugin add pii-guard-jp@milkywebboy
```

Start `codex` and inspect the hook under **Hooks need review**. In the desktop app, open **Review hooks** in the composer. Approve the hook if you trust it. **Prompts go through unchecked until the first approval.** Test with fictional data.

```sh
codex exec --skip-git-repo-check "連絡先は 090-1234-5678 です"
```

Look for `hook: UserPromptSubmit Blocked`. To update, run `codex plugin marketplace upgrade milkywebboy`, restart Codex and review the hook again. After an update, prompts can be blocked pending approval.

### Claude Code

For Claude Code 2.1.76 or later, run the following commands.

```sh
claude plugin marketplace add milkywebboy/pii-guard-jp
claude plugin install pii-guard-jp@milkywebboy
```

Restart Claude Code, then check with the same fictional phone number.

```sh
claude -p "連絡先は 090-1234-5678 です"
```

Check for a PII Guard message indicating that submission stopped. Some older CLI versions suppress the warning. To update, run `claude plugin marketplace update milkywebboy` followed by `claude plugin update pii-guard-jp@milkywebboy`. If migrating from the previous name, install the new plugin before removing the old marketplace. See the [migration instructions](../README.md#claude-code-で使う).

## Register your clients

Both tools share the local dictionary. **Unregistered short names can go undetected.** Export a client list locally, then import it in your own terminal. Keep the file and its contents out of AI chats and public repositories.

For a Codex-only installation, replace the sample file path with your own.

```sh
python3 ~/.codex/plugins/cache/milkywebboy/pii-guard-jp/*/scripts/pii_guard.py --import-clients ~/Downloads/clients.csv
```

If you installed the Claude Code marketplace, use this path instead.

```sh
python3 ~/.claude/plugins/marketplaces/milkywebboy/scripts/pii_guard.py --import-clients ~/Downloads/clients.csv
```

Restrict agent access to the dictionary and backups using the [permission settings](../README.md#2-ai-に辞書を読ませない). By default, blocked originals are backed up locally. Backups older than seven days are removed on the next save. Set `save_blocked_prompt` to `false` in your [configuration](../README.md#設定) to turn this off. Codex input history is separate.

## What the check covers

- Typed or pasted prompt text, including registered client names, Japanese personal data, credentials and custom patterns. Names and free-form confidential information can be missed.
- Attachments, file reads, images, tool output, ordinary web chats and cloud tasks are outside its scope.
- The hook blocks on scanner failure. On Claude Code before 2.1.295 and Codex before 0.173 a timeout can allow submission. Review the prompt yourself before sending.

Read the technical notes on [testing both hooks](https://dev.milkywebboy.chatgpt.site/notes/guard-hooks) and [matching client aliases](https://dev.milkywebboy.chatgpt.site/notes/guard-clients) (Japanese with English summaries). [Subscribe to releases](https://github.com/milkywebboy/pii-guard-jp/releases.atom).

[MIT license](../LICENSE). Independent project, unaffiliated with OpenAI or Anthropic.
