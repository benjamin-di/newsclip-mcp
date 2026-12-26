# Connect your assistant to Newsclip

The local server runs on your machine over standard input and output (stdio).
It uses your account's access and can read and write your archive. Only add it
to a client you trust. Article text sent to your assistant is subject to that
client's data policy.

For a first search, use Linux with [uv](https://docs.astral.sh/uv/) on your
PATH. Check that `uvx --version` works. The examples use Python 3.13. Native
Windows lacks the POSIX locks Newsclip needs. For a desktop app on a different
machine, use the [remote server](#remote-server) if the app supports it.

Choose **one** setup below. Merge entries into existing files so you keep your
other servers. The first launch downloads the package and its dependencies.

## Claude Desktop

On a compatible host, open **Settings → Developer → Edit Config**.
Add this to `claude_desktop_config.json`, then fully quit and reopen Claude.

```json
{
  "mcpServers": {
    "newsclip_local": {
      "command": "uvx",
      "args": ["--python", "3.13", "--from", "newsclip[local,mcp]", "newsclip", "mcp"]
    }
  }
}
```

## Claude Code

Run in your terminal, then open a new session and check `/mcp`.

```sh
claude mcp add --transport stdio --scope user newsclip_local -- uvx --python 3.13 --from 'newsclip[local,mcp]' newsclip mcp
```

## Cursor

Put the [same JSON as Claude Desktop](#claude-desktop) in
`~/.cursor/mcp.json` for your user or `.cursor/mcp.json` for one project.
Check that `newsclip_local` is enabled in Cursor's MCP settings.

## VS Code

For Copilot's shared MCP configuration, add this to
`~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json` if set).
Reload the window and check the tools available in agent mode.

```json
{
  "mcpServers": {
    "newsclip_local": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--python", "3.13", "--from", "newsclip[local,mcp]", "newsclip", "mcp"]
    }
  }
}
```

If your version uses the older `.vscode/mcp.json` workspace file, change
the top-level key from `mcpServers` to `servers` in that file.

## Codex

Run in your terminal, then start a new session and check `/mcp`.

```sh
codex mcp add newsclip_local -- uvx --python 3.13 --from 'newsclip[local,mcp]' newsclip mcp
```

## Check the connection

Look for [seven tools](API.md#mcp) under `newsclip_local`. Review tool
requests before allowing them. [Compare two public CNBC articles](../README.md#compare-two-articles),
save one and reopen it by title in a new chat. The archive tools work without
publisher access.

- **Command missing?** Run `command -v uvx` and set `command` to the full path
  it prints. Desktop apps may have a different PATH from your shell.
- **No MCP command?** Try `uvx --refresh --python 3.13 --from 'newsclip[local,mcp]' newsclip mcp --help`.
  The base package installs the remote client. The examples above work across
  the 2.6.12 and 2.6.13 releases. From 2.6.13, `newsclip[mcp]` also includes
  the local runtime.
- **Search returned nothing?** Check source status. Try the
  [CNBC command](../README.md#quick-start) to isolate client setup from
  publisher access. Some [publishers](PROVIDERS.md) need a browser or sign-in.

## Remote server

To connect subscriptions, use the [standalone server](DEPLOYMENT.md).
Configure a client that supports Streamable HTTP and secure bearer-token
storage with your user endpoint, such as `https://reader.example.com/users/alice/mcp`.
Keep tokens out of chat and project files. The remote server adds `connect`
for [human sign-in](../README.md#connect-subscriptions). A local archive
and a remote archive are separate.
