# Newsclip MCP

<!-- mcp-name: io.github.benjamin-di/newsclip-mcp -->

**Compare news coverage with your AI assistant and keep a private, searchable
archive.** Ask what each source adds, follow the links to the original reporting,
and reopen saved articles in a later conversation.

- **[Try public news locally](#quick-start)** with CNBC. No subscription, API key or Docker required.
- **[Connect your subscriptions](#connect-subscriptions)** to read the Financial Times, Bloomberg or The Wall Street Journal. Publisher sign-in requires a self-hosted server.

[Set up your assistant](#use-your-assistant) · [Try a research question](#compare-two-articles) · [All 10 publishers](#publishers)

![Fictional example. Bloomberg reports that bond yields fell before a rate cut, the FT says another cut is uncertain, and the WSJ finds mortgage rates unchanged. Later the saved WSJ story confirms the loan term was 30 years.](https://raw.githubusercontent.com/benjamin-di/newsclip-mcp/main/docs/research.svg)

Newsclip checks that the full text matches the requested article and returns
it with the source URL. A paywall preview fails that check. Your assistant
does the comparison. You can also use the CLI or Python without an assistant.

## Quick start

Try CNBC on Linux with [uv](https://docs.astral.sh/uv/). This local example
uses Python 3.13 and needs no subscription, API key, or Docker setup.

```sh
uvx --python 3.13 --from 'newsclip[local]' newsclip search "energy" --source cnbc --limit 3 --json
```

Look for headlines and URLs in `results`. If the list is empty, check `sources`
for a publisher error. If the source is healthy, try a broader topic.

### Use your assistant

Choose your client to run the local Model Context Protocol (MCP) server.

[Claude Desktop](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md#claude-desktop) · [Claude Code](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md#claude-code) · [Cursor](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md#cursor) · [VS Code](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md#vs-code) · [Codex](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md#codex)

To add Newsclip to Claude Code, run this command in your terminal.

```sh
claude mcp add --transport stdio --scope user newsclip_local -- uvx --python 3.13 --from 'newsclip[local,mcp]' newsclip mcp
```

Reload the client and check that it lists seven Newsclip tools.

### Compare two articles

Try these prompts with public news. Results change as stories are published.

**1. Compare the reporting**

> Use Newsclip to search CNBC for “energy”. Read the first two full articles.
> What does each tell me about energy prices? Link each claim to its source.
> If the stories cover different markets, explain the difference. Flag any
> article you couldn't read. Don't save anything yet.

**2. Keep one source**

> Save the first article you could read to my Newsclip archive. Give me its
> exact title and source URL.

**3. Check the source in a new chat**

Replace `TITLE` with the saved title and use the same Newsclip server.

> Search only my Newsclip archive for “TITLE”. Reopen the saved article and
> tell me what it says about prices. Include the original URL. Don't visit
> the publisher.

Check that the URL matches the one you saved. The last step uses the archived
text, even if the publisher has since updated the story.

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

- [Install from PyPI](https://pypi.org/project/newsclip/) · [MCP client setup and troubleshooting](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLIENTS.md)
- [CLI and Markdown export](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/CLI.md) · [Python, HTTP and MCP](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/API.md)
- [Sign-in and permissions](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/AUTHENTICATION.md) · [Shared subscriptions](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/SHARING.md)
- [Deployment and backups](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEPLOYMENT.md) · [Upgrades](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/UPGRADING.md) · [Maintenance](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/MAINTENANCE.md)
- [Architecture](https://github.com/benjamin-di/newsclip-mcp/blob/main/ARCHITECTURE.md) · [Roadmap](https://github.com/benjamin-di/newsclip-mcp/blob/main/ROADMAP.md) · [Development](https://github.com/benjamin-di/newsclip-mcp/blob/main/docs/DEVELOPMENT.md) · [Contributing](https://github.com/benjamin-di/newsclip-mcp/blob/main/CONTRIBUTING.md) · [Report a security issue](https://github.com/benjamin-di/newsclip-mcp/blob/main/SECURITY.md)

[MIT license](https://github.com/benjamin-di/newsclip-mcp/blob/main/LICENSE) for original code.
[Third-party notices](https://github.com/benjamin-di/newsclip-mcp/blob/main/NOTICE) apply to dependencies.
Newsclip is independent of the publishers listed above.
