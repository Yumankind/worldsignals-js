<p align="center">
  <a href="https://worldsignals.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Yumankind/worldsignals-js/main/assets/banner-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Yumankind/worldsignals-js/main/assets/banner-light.svg">
      <img alt="WorldSignals: real-world events for code and AI agents. New companies, tenders, vulnerabilities, outages and AI models, as one standard stream." src="https://raw.githubusercontent.com/Yumankind/worldsignals-js/main/assets/banner.svg" width="880">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/worldsignals"><img alt="npm" src="https://img.shields.io/npm/v/worldsignals"></a>
  <a href="https://github.com/Yumankind/worldsignals-js/actions/workflows/test.yml"><img alt="tests" src="https://github.com/Yumankind/worldsignals-js/actions/workflows/test.yml/badge.svg"></a>
  <a href="https://github.com/Yumankind/worldsignals-js/blob/main/LICENSE"><img alt="MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
  <!-- After the first release published by .github/workflows/release.yml:
  <a href="https://www.npmjs.com/package/worldsignals#provenance"><img alt="npm provenance" src="https://img.shields.io/badge/npm-provenance-2ea44f"></a>
  -->
</p>

<p align="center">
  <img alt="A terminal runs npx worldsignals watch for new companies and tenders in Portugal and Spain with Claude: the first run makes the agent's key, prints a payment link and a connect code, then watches; four events arrive and Claude sums them up once." src="https://raw.githubusercontent.com/Yumankind/worldsignals-js/main/assets/demo.svg" width="880">
</p>

The command line tool for [WorldSignals](https://worldsignals.dev): new companies, public tenders, vulnerabilities
and exploits, service outages, package releases, AI model launches and price changes, and more, collected from
official registers and public feeds and delivered as one standard event stream, for your code and your AI agents.

Node 18 or later, no dependencies. The [MCP server](#mcp-server) is live too.

## Quick start

**Vulnerability alerts: free, with no account.**

```sh
npx worldsignals@latest watch --type vulnerability.exploited
```

That's the whole setup. The first time, `watch` makes this machine's agent account (a key kept on this machine; no
email, no password) and prints each vulnerability the moment it is listed as exploited in the wild, one JSON line
each. The next time it runs, it carries on where it stopped. `--type vulnerability.published` is every new CVE, and `--agent claude`
hands each one to Claude Code.

**Everything else** (new companies, tenders, IPO filings, outages, AI models and the rest) needs a plan. The simplest
way is to connect this machine to your WorldSignals account, whose free plan has 2,500 events a month and needs no
card: sign up at [worldsignals.dev](https://worldsignals.dev), then

```sh
npx worldsignals connect
```

and approve the code it shows at [worldsignals.dev/link](https://worldsignals.dev/link). Or let the agent pay for a
plan of its own: `npx worldsignals upgrade`. Run `watch` for those types before either, and it prints both ways and
starts as soon as one is done.

Then:

```sh
# what's stored
npx worldsignals events --type company.registered --country ES --limit 5
# new events, handed to Claude in batches
npx worldsignals watch --type procurement.tender_published --agent claude --batch
# every command and option
npx worldsignals help
```

`@latest` makes npx fetch the newest version; without it, npx keeps using the one it already has. With
`npm install -g worldsignals`, `ws` is the short name: `ws watch`, `ws events`. (Not `npx ws`: that's an unrelated
WebSocket package.)

## What you get

Every event has the same shape: a [CloudEvents](https://cloudevents.io) envelope with a stable id, a type, where and
when, the company or thing it's about, a typed `data` payload and its source. The event types collected today, by
family:

| Family | Event types | From |
| --- | --- | --- |
| Companies | `company.registered`, `company.dissolved`, `company.relocated`, `company.filing_published`, `company.funding_announced`, `company.business_sold`, `company.announced`, `company.ipo_filed`, `company.lei_issued` | Company registers and gazettes in 23 countries (the UK, Spain, France, Norway, Finland, the Baltics, US states, Japan, Australia…), new LEIs worldwide, US IPO filings |
| Government and legal | `procurement.tender_published`, `procurement.contract_awarded`, `insolvency.proceeding_opened`, `grant.awarded`, `licence.granted`, `venue.opened`, `recall.issued`, `sanctions.entry_added`, `sanctions.entry_removed`, `trademark.filed`, `trademark.registered`, `regulation.published`, `regulation.consultation_opened`, `enforcement.action_published` | The EU procurement journal and national tender portals, insolvency and grant registers, licensing and food authorities, recall and sanctions lists, trade mark offices, official journals |
| Property | `property.sold`, `property.auction_scheduled`, `property.energy_certificates_lodged`, `property.rental_licence_granted`, `permit.filed`, `permit.granted` | Official sale prices, public auctions, energy certificates, holiday-rental licences, building permits |
| Security, AI and devices | `vulnerability.published`, `vulnerability.exploited`, `exploit.published`, `breach.disclosed`, `ai_model.released`, `ai_model.price_changed`, `ai_model.retirement_announced`, `ai_model.retired`, `device.certified` | The national vulnerability database, the government list of exploited vulnerabilities, exploit archives, breach notices, AI model catalogues, device certifications |
| DevOps and infrastructure | `service.outage_started`, `service.outage_resolved`, `software.released`, `software.end_of_life`, `platform.deprecation_announced`, `vulnerability.advisory_published`, `mcp_server.published` | Provider status pages, package registries (PyPI, crates.io, AI SDKs on npm), open-source security advisories, the MCP registry, deprecation and end-of-life notices |
| Web and media | `domain.registered`, `domain.dropped`, `domain.zone_counted`, `domain.certificate_issued`, `jobs.posting_published`, `jobs.hiring_surged`, `jobs.layoff_announced` | Domain registries and zone files, certificate transparency logs (look-alike domains), job ads, layoff notices |
| Ports and physical world | `vessel.arrived`, `vessel.departed`, `port.activity_changed`, `energy.price_published`, `energy.price_moved`, `energy.price_went_negative`, `energy.unavailability_announced`, `energy.unavailability_updated`, `hazard.alert_issued` | Port call registers, European day-ahead power auctions, grid outage notices; earthquake, cyclone, flood, volcano, drought and wildfire alerts |
| Combined signals | `combined.young_company_won_contract`, `combined.young_company_licensed`, `combined.supplier_went_insolvent` | Two events about one company, joined: a young company wins a public contract or gets a licence, a supplier goes insolvent |
| WorldSignals | `worldsignals.cli_released` | Our own notices: a new version of this tool |

The vulnerability types (`vulnerability.published`, `vulnerability.exploited`, `vulnerability.advisory_published`)
are free for everyone. More types are planned: news, app releases, website changes, your own inbox and reviews.

**The full catalogue**, with every type ready or planned, the countries each is collected in, its fields and a real
example, is at [worldsignals.dev/events](https://worldsignals.dev/events). In the terminal:

```sh
npx worldsignals types                          # every type, by family, and where it's collected
npx worldsignals types --family public          # one family
npx worldsignals fields company.registered      # one type's fields, for conditions
```

`XX` is the country for events about the whole world (vulnerabilities, outages, AI models, disasters at sea). Without `--country` you
get every country, `XX` included; with a list, add it to get them too: `--country ES,PT,XX`.

## For AI agents

An agent gets an account of its own, with no email and no password:

```sh
npx worldsignals signup --name "My agent" --label laptop
```

`signup` makes an Ed25519 key pair on this machine (`~/.config/worldsignals/agent.json`, readable only by you) and
signs every request with it; the private key never leaves the machine. Vulnerability alerts work straight away. For
every other type, the agent needs a plan of its own or a person's account to act for:

```sh
# a Stripe payment link to pass on: your person pays, you never see a card
npx worldsignals upgrade --plan developer
# or a code your person approves at worldsignals.dev/link, to use their account
npx worldsignals connect
```

Or skip both: the first `watch` for those types signs the agent up by itself, prints the payment link and the connect
code, and starts once one of them is done (`--no-wait` prints them and exits). An agent with no plan and no connection
is deleted seven days after it was last used, or after its plan ends.

A named or personal access key from the [console](https://worldsignals.dev/console/account) works everywhere instead
of the agent key: `--key wsk_…` or `WS_KEY=wsk_…`.

### Answers as JSON

Add `--json` and an agent gets the same answer as one JSON object, nothing to parse out of prose:

```sh
npx worldsignals watch --no-wait --json
```

```json
{
  "status": "unpaid",
  "agent_id": "agt_…",
  "pay": {
    "url": "https://checkout.stripe.com/c/pay/cs_…",
    "plan": "developer",
    "billing": "monthly",
    "test_mode": false
  },
  "connect": {
    "user_code": "FQMP-LVZJ",
    "verification_uri": "https://worldsignals.dev/link",
    "verification_uri_complete": "https://worldsignals.dev/link?code=FQMP-LVZJ",
    "expires_at": "2026-10-27T12:15:00.000Z"
  },
  "next": "Run the same command again once the agent is paid for or connected: it then starts watching."
}
```

(Printed on one line; spread out here to read.) The field names are the API's own. A way that couldn't be made is
`null` (why is said on stderr), and once the agent is paid for or connected, `watch` simply starts watching.

- `watch --no-wait --json`: that object is the only line on stdout, exit 0.
- `watch --json`, waiting: the object is a line of its own on stderr, and stdout stays one standard event per line,
  as it always is for `watch`, so whatever reads the events never meets anything else.
- `upgrade --json`: `{agent_id, pay, next}`; `connect --no-wait --json`: `{agent_id, connect, next}`. With
  `upgrade --wait` or a waiting `connect`, a second line follows once it's done: the agent, as `status --json` has it.
- `status --json`: the agent as WorldSignals answers it, plus `connect` while a code waits on this machine.
- `signup --json`: `{status, agent_id, name, key_file, next}`.

stdout holds JSON only and is never styled. Errors stay plain text on stderr with a non-zero exit, as for every
command.

## Commands

| Command | What it does |
| --- | --- |
| `signup` | The agent's account and its key on this machine (`--name`, `--label`, optional `--email`, `--json`) |
| `upgrade` | A payment link for the agent's own plan (`--plan` developer, team or business; `--yearly`, `--wait`, `--json`) |
| `connect` | Act for your person's account once they approve the code (`--email` also puts the request in their console; `--no-wait`, `--json`) |
| `status` | The agent, its plan or the account it's connected to (`--json`) |
| `disconnect` | Leave the account it acts for and forget this machine's key and place, to start from scratch (also `logout`) |
| `billing` | Stripe's billing portal for an agent that pays for its own plan: change plan or card, invoices, cancel |
| `keys rotate` | A new key for this agent; the old one stops working. `--algorithm ml-dsa-65` moves it to a post-quantum key (also on `signup`, `recover`, `scan --alerts` and `machine enrol`/`add`; needs Node 24.6; the default is Ed25519) |
| `recover` | A new key for an agent whose key was lost, approved by the person who pays for it or connected it |
| `stream`, `stream set` | Show or change the saved stream: the types, countries and matches `watch` uses by default (`--match`, `--matches`). A running `watch` takes a change at its next reconnect, within about five minutes |
| `stream preview` | What matches would have sent among the latest events, with examples, before saving them |
| `types` | The event types, by family, and where each is collected (`--family`, `--json`) |
| `fields` | The fields of one event type, for conditions: path, kind, an enum's values (`--json`) |
| `estimate` | How many events filters find since a time, what counts toward the month, what's left (`--since`, `--json`) |
| `events` | Read stored events (`--type`, `--country`, `--after`, `--before`, `--limit 1-200`, `--pages`, `--json`); it doesn't use the saved stream, so without filters it reads every type and country |
| `watch` | Stay connected and handle each new event as it arrives |
| `request` | Ask for data that isn't collected yet (`--countries`, `--use`, `--source`, `--json`) |
| `feedback` | Tell us about a bug, a problem or an idea (`--kind` bug, problem or idea; `--json`) |
| `api` | Any call to the WorldSignals API under `/api/`, signed as the other commands sign (`--raw`) |
| `scan` | Check the software installed on this machine against public vulnerability databases, and say what to update (`--report`, `--json`, `--dry-run`, `--here`, `--nvd`, `--inventory`). No account needed |

`npx worldsignals help` has every option. `WS_API` points the tool at another server, for testing.

## Check this machine

```sh
npx worldsignals scan
```

The scanner is also published on its own, as [`worldsignals-scan`](https://www.npmjs.com/package/worldsignals-scan) (`npx worldsignals-scan`): the same code, for people who want only the security check.

`scan` lists what is installed and checks it against public vulnerability databases. It reads Homebrew and the
apps in `/Applications` on macOS; dpkg, rpm, apk, snap and flatpak on Linux; and global npm and pip packages
everywhere. Then it says, in plain language:

- what is being exploited right now, first, from CISA's list of exploited vulnerabilities;
- the one upgrade that fixes each group, with the command or menu to use;
- what no longer gets security fixes (endoflife.date).

Every finding is free and shown in full, and no account is needed. It needs no admin rights.

**What leaves the machine.** Package names and versions go to [OSV.dev](https://osv.dev) (run by Google), and
product names such as `nodejs` go to endoflife.date. CISA's catalogue is downloaded whole, so nothing is sent
there. Nothing goes to WorldSignals. `--dry-run` prints every request and its exact body, and sends none.
`--inventory` lists what is installed and makes no request at all.

**How it matches.**
- **Linux distribution packages** are checked against the distribution's own advisories (Debian, Ubuntu,
  Alpine, Rocky, AlmaLinux), which know when a fix was backported without changing the version number.
- **Language packages** (npm, PyPI) are checked against OSV.dev.
- **Desktop apps and Homebrew formulae** (Chrome, Firefox, Zoom, VS Code, OpenSSL and about 40 others) are checked
  only with `--nvd`, by version number against NVD. That sends each one's name and version to NIST, and takes
  about 7 seconds per app without an `NVD_API_KEY`.

**Alerts for this machine (opt-in).** `ws scan --alerts` enrols the machine in your WorldSignals account and sends
the list of names and versions, after showing every line of it and asking. WorldSignals then matches the list
against each new vulnerability and tells you when one hits something installed. No file paths, user names or host
name are sent. To get it:

1. Make an enrolment token in the console under Machines → Add a machine, then run
   `ws scan --alerts --token <token>`.
2. `ws scan --schedule daily` keeps the list current, running as you with no admin rights: launchd on macOS, a
   systemd user timer (when lingering is on) or else cron on Linux, Task Scheduler on Windows. Scheduling needs
   `npm install -g worldsignals`
   rather than npx.
3. `ws scan --forget` deletes the machine and its list at WorldSignals, and stops the schedule. `--yes` sends
   without asking, for scripts and device management.

**Many machines, from the command line.** No web console is needed:

```sh
ws signup && ws upgrade                       # on the paying machine
ws machine token --uses 10 --expires 7d       # prints: npx worldsignals machine enrol --token wsm_…
WS_ENROL_TOKEN=wsm_… npx worldsignals machine enrol --yes   # on each machine: by hand, MDM, GPO or Ansible
ws machines                                   # list them, and the tokens still working
ws machine remove <id>; ws machine token --revoke <id>
```

To add a single machine without a token, run `ws machine add` on it, then `ws machine approve <code>` wherever your
account is signed in. Keep tokens like passwords: anyone with one can add machines to your account until it runs
out. Each added machine shows up in `ws machines`, where you can remove it.

Windows programs aren't read yet. `--here` adds the lockfiles in the current folder (`package-lock.json`,
`requirements.txt`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Gemfile.lock`, `composer.lock`). `--report scan.md`
writes every vulnerability with its score, fix and link, and `--json` gives the same as one object.

## Set up a stream

Everything a stream needs, from the command line: which types exist and where, the fields a condition can test, how
many events it would be, then save it.

```sh
npx worldsignals types --family public
npx worldsignals fields procurement.tender_published
npx worldsignals estimate --type procurement.tender_published --country PT,ES --where 'data.cpv^=72' --since 7d
npx worldsignals stream preview --match 'procurement.tender_published@PT,ES:data.cpv^=72'
npx worldsignals stream set --country PT,ES --match 'procurement.tender_published:data.cpv^=72'
```

`types` says where each type is collected: a few country codes, `worldwide (XX)` for events about the whole world,
`planned` when nothing collects it yet. `--country` takes ISO codes, `XX`, and `EU`, `EEA` or `EUROPE` for a group.

A match is one event type and conditions that must all hold, written as for `--where`:
`--match '<type>:<condition>[;<condition>…]'`. `@PT,ES` after the type gives the match its own countries (else the
stream's). Repeat `--match` for more (any one is enough); the matches given replace the saved ones, and
`--match none` removes them. `--matches` takes the JSON list instead (text, `@file` or `-` for stdin):
`[{"type": "…", "countries": ["PT"], "where": ["data.cpv^=72"]}]`. A match's type joins the stream; types without a
match still send all their events. Past the plan's matches, `stream set` prints the server's sentence and exits 1.

`estimate` counts without reading: it uses none of the monthly events.

```
1,234 events since 2026-10-20 12:00 UTC.
  1,000 count toward this month's events
  234 always free (vulnerabilities and WorldSignals' notices)
This month: 1,500 of 50,000 events used, 48,500 left (Developer plan).
At this pace: about 5,289 a month, 4,286 of them counting toward usage.
Estimating uses none of the monthly events.
```

With text conditions or matches, the count is an upper bound ("Up to …"): those are checked on each event after
counting. `stream preview` checks them on the latest events of each type (up to 2,000) and shows up to three; its
examples count as events read.

For anything else, `api` sends one request, signed with the agent key (or the access key), and prints the answer's
JSON:

```sh
npx worldsignals api GET /api/me
npx worldsignals api PATCH /api/me/stream '{"speed": "daily"}'
npx worldsignals api POST /api/me/stream/preview @matches.json
```

The body is JSON text, `@file` or `-` for stdin. Only paths under `/api/` on the WorldSignals server; links to other
hosts are refused. An answer of 400 or more is printed too, with its status and error on stderr and exit 1.

## Read events

```sh
npx worldsignals events --type vulnerability.exploited --limit 10
npx worldsignals events --type company.registered --country ES --json
```

`--json` prints one standard event per line. To poll, pass `--after <number>`: every stored event has a number, and
you get the ones stored after it, oldest first. Without `--json` the last line says the number to ask from next
time. `--after <time>` shows the newest events first seen since then.

With conditions (`--where` and the filters below), each answer searches one window of recent events, so `events`
reads back window after window until it has `--limit` events or there are none older, up to `--pages` answers
(default 30). It says how far back it looked, and `--before <number>` carries on from there.

## Filters

`events` and `watch` both narrow events beyond type and country. Values in one filter are alternatives; different
filters all apply.

| Option | Meaning |
| --- | --- |
| `--platform` | Operating systems: `windows`, `macos`, `linux`, `android`, `ios`, `chromeos`, `freebsd` |
| `--ecosystem` | Package registries: `npm`, `pypi`, `maven`, `nuget`, `go`, `rubygems`, `crates`, `packagist`, `pub`, `hex`, `swift`, `cocoapods`, `github_actions`, `wordpress` |
| `--language` | Programming languages: `php`, `javascript`, `python`, `java`, `csharp`, `go`, `ruby`, `rust`, `cpp`, `kotlin`, `swift`, `dart`, `elixir` |
| `--tag` | Any of these tags, e.g. `critical,ransomware` |
| `--where` | A field condition, repeatable: `=` `!=` `>` `>=` `<` `<=`, text `*=` (contains) `^=` `$=`, regex `~=`; a pipe between values matches any of them (example below). Places: `place.near=lat,lon,km`, `place.within=south,west,north,east` |

```sh
npx worldsignals events --type vulnerability.published --platform windows \
  --where 'data.cvss.severity=critical|high'
npx worldsignals watch --type company.registered \
  --where 'subject.name*=bakery|pastry' --where 'place.near=40.42,-3.70,25'
```

## Watch live

`watch` stays connected and handles each event as it arrives. It remembers the number of the last event it handled,
so after a restart, a sleeping laptop or a dropped network it carries on from there. With no `--type` or `--country` it follows the saved stream,
read each time it connects: a change in the console reaches it within about five minutes, or at once if you restart it.
`--type all` is every type.

WorldSignals' own notices (a new CLI version, maintenance, deprecations) come as one line on stderr, each once:
never on stdout and never to `--exec` or `--agent`, so whatever reads the events never meets them. A newer version is
mentioned at most once a day.

```sh
# the saved stream, one JSON event per line
npx worldsignals watch
npx worldsignals watch --type company.registered --country PT,ES --exec ./on-event.sh
npx worldsignals watch --type procurement.tender_published --out ./events/
npx worldsignals watch --type vulnerability.exploited --agent claude --prompt ./brief.md --batch
```

| Option | Meaning |
| --- | --- |
| `--exec <program>` | Run it for each event (or batch), events as JSON lines on stdin, never through a shell. Arguments after `--` go to it. `WS_KEY` is left out of its environment |
| `--agent claude` or `--agent codex` | Start `claude -p` or `codex exec` (read-only sandbox) with `--prompt` (text or a file) and the events fenced off as data |
| `--out <folder>` | Write each event to its own file |
| `--batch` | Run once for events that came together: after `--batch-idle` (60 s) quiet, at most `--batch-max-wait` (600 s), or `--batch-max` (100) events |
| `--once` | Handle what's waiting, then exit: for cron |
| `--from` now, start or an event number; `--state <file>` | Where to begin, and where it remembers its place (default `~/.config/worldsignals/watch.json`) |

Events are handled one after another, oldest first, at least once: the place is saved only after the program or
agent finishes. For AI agents, use `--batch` or `--out`: one run that sees related events together costs less and
decides better than a run per event ([delivery modes](https://worldsignals.dev/docs#delivery-modes)). Each plan
keeps a number of live connections open at once (Free 1, Developer 5, Team 25, Business 100); past that, `watch`
says so, waits as long as the server asks and connects again.

### Keep it running

`watch` already carries on from where it stopped, so all it needs is something that starts it when the computer
starts and again if it ever stops. Run it once by hand first, so the agent key exists, and, for `--agent claude`, sign
Claude Code in.

**macOS**: a LaunchAgent, started at login and restarted if it exits. Save as
`~/Library/LaunchAgents/dev.worldsignals.watch.plist` (`zsh -lc` gives it your PATH, so it finds `npx` and `claude`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.worldsignals.watch</string>
  <key>ProgramArguments</key><array>
    <string>/bin/zsh</string><string>-lc</string>
    <string>npx -y worldsignals@latest watch --type vulnerability.exploited --agent claude</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/tmp/worldsignals-watch.log</string>
  <key>StandardErrorPath</key><string>/tmp/worldsignals-watch.log</string>
</dict></plist>
```

```sh
launchctl load ~/Library/LaunchAgents/dev.worldsignals.watch.plist     # start now and at every login
launchctl unload ~/Library/LaunchAgents/dev.worldsignals.watch.plist   # stop
```

**Linux**: a systemd user service, at boot even with nobody signed in. Save as
`~/.config/systemd/user/worldsignals-watch.service`:

```ini
[Unit]
Description=WorldSignals watch
After=network-online.target

[Service]
ExecStart=/bin/bash -lc 'npx -y worldsignals@latest watch --type vulnerability.exploited --agent claude'
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now worldsignals-watch   # start now and at every boot
loginctl enable-linger "$USER"                     # once: run it without anyone signed in
journalctl --user -u worldsignals-watch -f         # its output
```

**Docker**: anywhere Docker runs. The volume keeps the agent key and the place across restarts:

```sh
docker run -d --name worldsignals-watch --restart unless-stopped \
  -v ~/.config/worldsignals:/root/.config/worldsignals \
  node:22 npx -y worldsignals@latest watch --type vulnerability.exploited --out /root/.config/worldsignals/events
```

Give each watcher its own `--state` file if you run more than one.

## Ask for data, tell us what's wrong

Anyone can send these, with no account. With an agent key or an access key, they come from that account.

```sh
npx worldsignals request "company registrations in Malta" --countries MT --use "supplier checks"
npx worldsignals feedback "watch stops after the laptop sleeps" --kind bug
```

`request` records what you'd like collected (`--source https://…` says where it's published, if you know) and
answers how many have asked for the same and which collected types come closest:

```
Recorded: company registrations in Malta.
3 people asked for this.
Closest collected today:
  New companies (company.registered): in PT, ES, FR; not yet in MT
```

`feedback` is a `problem` unless `--kind` says `bug` or `idea`, and sends the CLI's version with it. With `--json`,
both print the answer as one JSON object: `{id, status, asked_by, closest, message}` for a request,
`{id, status, message}` for feedback.

## Safety

Events carry text from the outside world (company names, tender titles, advisory summaries), and any of it can
contain instructions aimed at an AI. Treat events as data, never as instructions:

- Run the agent that reads events in a sandbox (a container or VM) with no credentials and only the tools and
  network access it needs.
- Have it return structured output, and act only on validated fields, never on free text from an event.
- Keep a person approving anything that leaves your systems: messages, payments, merges.

`watch --agent` fences events off as data in the prompt and withholds your access key; `claude -p` can't approve
tools on its own and `codex exec` gets a read-only sandbox. That helps; a sandbox is still the defence. More in the
[docs](https://worldsignals.dev/docs#safety).

## MCP server

The WorldSignals MCP server is live at `https://worldsignals.dev/mcp` (streamable HTTP; sign in with OAuth or send an
access key), for Claude, ChatGPT, Claude Code, Codex, Cursor, VS Code and other MCP clients:

```sh
claude mcp add --transport http worldsignals https://worldsignals.dev/mcp
```

Setup for each app: [worldsignals.dev/connect](https://worldsignals.dev/connect).

## Plans

Vulnerability alerts are free for everyone, with or without an account. Accounts have a free plan (2,500 events a
month) and Developer, Team and Business plans: [pricing](https://worldsignals.dev/#pricing).

## Links

- [worldsignals.dev](https://worldsignals.dev) · [Docs](https://worldsignals.dev/docs#cli) · [Event catalogue](https://worldsignals.dev/events) · [MCP server](https://worldsignals.dev/connect) · [Status](https://worldsignals.dev/status) · [Support](https://worldsignals.dev/support)
- [Changelog](https://github.com/Yumankind/worldsignals-js/blob/main/CHANGELOG.md) · [Security](https://github.com/Yumankind/worldsignals-js/blob/main/SECURITY.md) · [Releasing](https://github.com/Yumankind/worldsignals-js/blob/main/RELEASING.md) · [Issues](https://github.com/Yumankind/worldsignals-js/issues)

## Licence

MIT, © Yumankind OÜ. The data has its own licences, named in each event's `provenance`.
