# Newsclip MCP

**Search news across 10 publishers, read full articles with your existing
subscriptions, and keep a searchable archive.** Use Newsclip from an AI
assistant over the Model Context Protocol (MCP), the command line, or Python.

[Try a public search](#quick-start) · [Connect subscriptions](#connect-subscriptions) · [Publisher access](#publishers) · [PyPI](https://pypi.org/project/newsclip/)

> **You**  Find recent AP and CNBC coverage of the grid expansion. What changed
> for households? Save the AP story.
>
> **Assistant**  AP reports that construction starts in June. CNBC says the
> proposed rate increase still needs approval. The start date is set, but the
> impact on bills is still uncertain. I saved the AP story.
>
> **You, later**  From my archive alone, when does construction start?
>
> **Assistant**  June, according to the saved AP article *Grid expansion gets
> a start date*.

*Illustrative conversation with invented stories.* Newsclip supplies the articles
and source URLs. Your assistant compares them. Newsclip checks that each article
matches the requested story and contains the full text before returning or
saving it. A paywall preview fails that check.

## Quick start

Try CNBC on Linux with [uv](https://docs.astral.sh/uv/). This local example
uses Python 3.13 and needs no subscription, API key, or Docker setup.

```sh
uvx --python 3.13 --from 'newsclip[local]' newsclip search "energy" --source cnbc --limit 3 --json
```

Look for headlines and URLs in `results`. If the list is empty, check `sources`
for a publisher error. If the source is healthy, try a broader topic.

### Use your assistant

For a client that reads `mcpServers` JSON, add this entry to its configuration.
The client starts Newsclip over standard input and output (stdio).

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

For Codex, add this to `~/.codex/config.toml` instead.

```toml
[mcp_servers.newsclip_local]
command = "uvx"
args = ["--python", "3.13", "--from", "newsclip[local,mcp]", "newsclip", "mcp"]
```

Reload the client and check that it lists seven Newsclip tools. Try these
three prompts.

1. **Find** — “Search CNBC for energy. Show me up to three headlines and links.”
2. **Read** — “Read the first article and summarize it. Include the source URL.”
3. **Keep** — “Save that article. Then find it by title in my archive and reopen it.”

Local tools run with your user account's access. Only connect clients you trust.
By default, `get` reads without saving and `save` writes to a private SQLite
archive. You can search and reopen saved articles without contacting publishers,
or export them as Markdown. Server operators can enable automatic saving or
a shared archive in [configuration](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEPLOYMENT.md#configuration).

## Publishers

| Full article access | Publishers |
| --- | --- |
| Public | AP News, CNBC, Reuters, Axios (excluding Pro) |
| Your subscription | Financial Times, The Wall Street Journal, Bloomberg, The Economist, The New York Times |
| Registered API key and permissions | The Guardian |

Search and reading have different requirements. For example, you can search FT
headlines before signing in. Bloomberg and The Economist also require a session
for search. Some sources need a browser or only cover a rolling window.
[Check access and coverage by publisher](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/PROVIDERS.md).

## Connect subscriptions

The standalone server adds an eighth tool, `connect`, for human sign-in.
The local stdio setup above cannot open a sign-in window.

1. **Choose a server.** If you run your own, follow the
   [setup guide](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEPLOYMENT.md)
   for Linux AMD64, Docker Compose, HTTPS and an OpenID Connect (OIDC) provider.
2. **Connect your client.** Use Streamable HTTP at your user URL plus `/mcp`
   (for example, `https://reader.example.com/users/alice/mcp`). Configure your
   bearer token in the client's secure authentication settings. Keep it out of chat.
3. **Ask to connect a publisher.** Open the Connections page returned by
   `connect`, authenticate, choose **Connect** and sign in on the publisher's
   page yourself. Your assistant never needs your publisher password.
4. **Try a story.** Ask your assistant to read a link your subscription covers.
   If you see `not_entitled`, check the article's access requirements.

Use only content you are authorized to access. Newsclip does not grant access
to paid content or rights to redistribute it.

## Documentation

- [CLI and Markdown export](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLI.md) · [Python, HTTP and MCP](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/API.md)
- [Sign-in and permissions](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/AUTHENTICATION.md) · [Shared subscriptions](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/SHARING.md)
- [Deployment and backups](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEPLOYMENT.md) · [Upgrades](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/UPGRADING.md) · [Maintenance](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/MAINTENANCE.md)
- [Architecture](https://github.com/benjamin-di/newsclip-mcp/blob/main/ARCHITECTURE.md) · [Roadmap](https://github.com/benjamin-di/newsclip-mcp/blob/main/ROADMAP.md) · [Development](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEVELOPMENT.md) · [Contributing](https://github.com/benjamin-di/newsclip-mcp/blob/main/CONTRIBUTING.md) · [Report a security issue](https://github.com/benjamin-di/newsclip-mcp/blob/main/SECURITY.md)

[MIT license](https://github.com/benjamin-di/newsclip-mcp/blob/main/LICENSE) for original code.
[Third-party notices](https://github.com/benjamin-di/newsclip-mcp/blob/main/NOTICE) apply to dependencies.
Newsclip is independent of the publishers listed above.
