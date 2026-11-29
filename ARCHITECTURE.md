# Architecture

All interfaces use one synchronous `NewsclipService`. Providers own publisher
URL identity, discovery, assessment and extraction details. Shared code owns
network budgets, browser leases, session storage and the SQLite archive.

```text
CLI / Python client / MCP
          |
authenticated user application
          |
    NewsclipService
     |     |     |
 providers |   SQLite archive
       verified session + retained browser profile
```

## User boundary

The standalone server loads a bounded user registry containing token hashes.
Each registered user has an independent mounted application at `/users/USER`.
Authentication checks that application's user token; a path or request field
cannot select another user's authority. Token rotation is checked on subsequent
requests. New users require a restart to create their mounted application.

Composition resolves every user's data and state roots independently, without
changing process-wide environment variables. Sessions, profiles, leases,
incidents, search cursors, archives and server exports use those roots.
A hosted subscription selection may capture another owner's session, profile,
native controls and account limits for one publisher. Composition keeps archives,
exports, timing and request diagnostics rooted at the requesting user; it never
runs the entire request in the owner's identity scope. Shared readers have no
credential acquisition or recovery-queue collaborators. The pure selection rules
come from `account-connections`; Newsclip owns the durable adapter and routing.
Callbacks preserve the construction user's context when invoked from a worker.
The host administrator remains trusted.

Federated search isolates both search execution and source reporting failures.
Unreadable containment state is reported for its captured source without losing
healthy results from other sources. An existing search error keeps its typed
reason; a reporting-only storage failure uses `persistence`. This reporting
boundary does not relax the native defense checks on article retrieval.

API delegation, browser management and publisher access are separate authority
layers. A gateway such as Agentgateway validates the API caller's audience,
scopes, explicit grant and group ceiling before selecting a registered backend
user. Newsclip validates its own native/proxy credential and user storage
boundary; those backend credentials do not implement OAuth delegation policy.
OIDC browser ownership cannot substitute for API admission, and a publisher
session cannot grant an agent new API permissions. See the complete
[permission and revocation model](docs/AUTHENTICATION.md#permission-boundaries).

## Human sign-in

The authenticated `connect` operation returns the permanent owner Connections
page without changing connection state. Only the mapped owner's POST Start
creates or replaces a short-lived relay link and pauses maintenance. Every
viewer request additionally requires a server-side
OIDC browser session mapped to that same registered user. The shared
signin-window OIDC module owns protocol validation, opaque sessions and fresh
reauthentication; Newsclip owns user bindings and publisher authority. A copied
link or MCP bearer cannot substitute for browser identity.
A separate private browser service validates the target and
opens a restricted signin-window. The person drives the publisher's page.
Top-level navigation is limited to the provider and required identity hosts;
resource requests and DNS resolution have explicit allowlists. Browser policy
blocks local files, downloads, password storage and general browser controls.

After the person signs in, Newsclip visits the configured verification article
and applies the provider's existing full-content checks. It closes Chromium
before publishing the new profile-bound session. Publication is atomic and
compares the generation present when the window opened, so an obsolete window
cannot overwrite a newer session. Failed candidates are discarded without
replacing existing verified authority.

Retained browser state and portable session authority are distinct. A profile
alone is not permission to read an article. Browser readers use the profile
associated with the active verified session and serialize access with leases.

Durable per-user/provider/account controls fence the actual session writer,
reader and maintenance. Disconnect persists its barrier before draining runtime
and profile leases, then removes active authority. Failed cleanup remains
blocked across restart. Human attempts carry an immutable revision as well as
the existing session-generation check; cancelled or superseded workers cannot
publish. Maintenance pauses for pending human attempts without resetting its
budgets or holds. Private archives remain independent of subscription access.

## Retrieval and persistence

An owned URL is fetched with the applicable user's session, extracted, and
assessed. Requested, final, canonical and extracted article identity must agree.
Negative authentication, challenge and paywall signals take precedence over
plausible prose. Only independently accepted FULL content becomes an Article.
A verified session does not establish entitlement to every article.

`get` returns accepted content transiently by default; setting
`NEWSCLIP_AUTO_ARCHIVE_GET=1` additionally commits accepted `FULL` retrievals
to the archive without persisting non-`FULL` responses. `save` commits
immutable raw-fetch evidence and an extraction revision in SQLite; Markdown is
a derived export. Re-extraction reads stored bytes, and archive search does not
contact providers. Backups use SQLite's consistent backup path rather than
copying live WAL files.

Multi-user deployments isolate each user's SQLite archive by default. Setting
`NEWSCLIP_SHARED_ARCHIVE=1` explicitly opts into one shared SQLite archive at
`<NEWSCLIP_DATA_HOME>/archive.sqlite3` across all registered users of the
instance while keeping Markdown exports, sessions, browser profiles, incidents
and request diagnostics per-user. Optionally setting
`NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH` (only valid when
`NEWSCLIP_SHARED_ARCHIVE=1`) atomically publishes a consistent `DELETE`-mode,
group-readable (`0640`) SQLite snapshot at startup and after each archive
mutation so external read-only consumers can mount it `:ro` without touching
live WAL/SHM sidecars.

## Optional account maintenance

The public package contains provider session maintenance and recovery policy.
`newsclip maintenance-cycle` coordinates bounded `auth keep` or scheduled
`provider-guard` work and returns a versioned, closed result. Each provider
retains its existing attempt budgets and holds. The provider-check reservation
is persisted before requests and survives restarts. A failed provider does not
prevent checking the others. Callers supply scheduling and notification delivery.

Generic browser, challenge and durable-state mechanisms come from signin-window.
Applications use its supported public APIs. Human windows remain independent of
credential automation. Readers have no maintenance authority simply because the
code is installed; the operator must separately supply credentials and grants.

The default credential adapter is 1Password. `NEWSCLIP_CREDENTIAL_READER` can
explicitly select an operator-installed `module:factory` implementing
signin-window's `CredentialReader`. References are opaque to Newsclip. A selected
backend failure never falls back to ambient 1Password credentials. The configured
planner factory is an independent integration point. Site identity, entitlement,
FULL article assessment and atomic session publication remain Newsclip policy.

Account references, credentials, runtime profiles, schedules, alert destinations
and installation-specific planner transports stay outside the public release.
Private deployments consume the accepted public images without a product fork.
