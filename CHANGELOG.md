# Changelog

One section per release, newest first. The release workflow publishes a
version's section as its notes and refuses a version without one. Each
section says what changed for an administrator and for the person using
Sluse, and what is still not proven.

## 0.4.6

**For the administrator**
- **The box keeps itself patched.** Minutes after each open, and every
  four hours while it stays open, the box installs Ubuntu's security fixes
  and new versions of the AI apps from their makers' repositories, through
  the egress proxy and the hosts it already allows. Nothing restarts under
  the person; a fix that needs a restart takes effect at the box's next
  open. Before, the box's Ubuntu was only as current as its last build.
- **The box's system builds faster**: the build no longer downloads every
  Ubuntu update since Canonical's image; the box does that itself. The box's
  system is rebuilt once more at the first open after this update.
- **Not run yet** on a device.

## 0.4.5

**For the person**
- **After signing in through Microsoft, the app takes over.** The sign-in
  browser handed Claude Desktop's link over only after asking, and then
  stayed in front of it. Each app's own link (`claude://`, and any other
  app in the box that has one) now opens the app without a prompt, and the
  sign-in browser closes at that moment, its Microsoft session with it.
- The box's build retries a download when the host's network drops for a
  moment, instead of failing or running long.

**For the administrator**
- **The box's system is rebuilt** at the first open after this update (15
  to 25 minutes), since the box's base changed.
- **Not run yet** on a device.

## 0.4.4

**For the person**
- **Sluse waits for Hyper-V after a restart.** Sluse's service can start
  before Hyper-V answers; it tried once, gave up, and the box's first build
  then failed with a message about something else (`Convert-VHD`, or "the
  egress proxy did not answer"). It now tries again for five minutes and
  builds the box's disk only once the device is ready.
- **Sluse puts the boxes' network address back when it is gone.** On a
  pilot's device the host lost 192.168.77.1 after Sluse had set it, and
  every open failed with "the egress proxy did not answer" until an
  administrator ran `sluse device init`. Each open now checks the address
  and sets it again; if it still is not there, the message says so.
- The problem report names Sluse's real version; it said 0.0.1.
- **Not run yet** on a device.

## 0.4.3

**For the person**
- **A box whose system image was deleted is rebuilt when it opens.** With
  `C:\ProgramData\Sluse\images\` deleted while the box was closed, the box
  would not start ("the chain of virtual hard disks is broken") and Try
  again did not help; Reset was the way out. Now the open builds the image
  again and makes the box on it, the person's files kept, with each step
  shown.
- **A box whose virtual machine is gone is made again when it opens**, the
  files kept. After a reset whose build failed, the next open said "This
  computer is not ready for Sluse" and offered no reset, so the person had
  no way out but IT.
- **Not run yet** on a device.

## 0.4.2

**For the administrator**
- **Sluse Admin always asks which account to sign in with.** It opens
  Microsoft's account picker at every sign-in instead of signing in as
  your Windows account, so an admin account kept apart from the everyday
  one can be picked. With PIM, it is one click more.
- The box still signs in as the account signed in to Windows, without
  asking; GUIDE says how to keep an account out of Sluse altogether.
- **Not run yet** on a device.

## 0.4.1

Security updates to two libraries; nothing else changes.

**For the administrator**
- `url` 2.5.9 (RUSTSEC-2026-0592: a crafted nested `blob:` address could
  overflow the stack) in Sluse Gate, Sluse Admin, the box's programs and the Sluse
  window; `cookie` 0.18.3 (RUSTSEC-2026-0594: private cookie nonces could
  repeat in a process that forks) in the Sluse window. No configuration
  change; install over 0.4.0.

## 0.4.0

v0.4: the box's side of the Sluse Platform. Without a platform in the
configuration, Sluse works as before.

**For the administrator**
- **Publish your configuration again from Sluse Admin before installing
  0.4.0.** The configuration's format is now version 4, and Sluse refuses
  a version 3 file by name, saying to publish it again. Open the saved
  `.json` in Sluse Admin and publish it: nothing in it has to change.
- **A configuration can name a Sluse Platform** (Advanced, "The Sluse
  Platform": its address and its API's scope). Each person then gets their
  configuration from the platform when they sign in, put in force without
  a second sign-in and checked again every hour. A configuration the
  platform sends is checked like any other, and one that would not load, names
  another Sluse registration, or names no platform, is refused and recorded; the one in
  force stays. Sluse Admin warns that the platform replaces this file's
  sources and egress.
- **Until the platform has answered once for a person, their box serves no
  source.** If the platform cannot be reached, the last configuration it
  sent for that person, kept on the PC, is used; with none kept, the box
  asks again every five minutes.
- **The Sluse log's records also go to the platform**, after each check-in,
  kept on the PC until it has stored them. The Event Log stays the record
  on the PC. New in the Event Log: **2100** (the platform's configuration
  in force, or confirmed), **2101** (one it sent was refused), **2102** (it
  could not be reached, or did not take the records).
- **Not run yet.** The platform itself is not built: all of this is tested
  against a stand-in platform, not on a device.

**For the person**
- With a platform named, the box's sources arrive with the sign-in. Before
  it, the console says "No sources yet: they come with your sign-in", and
  the agent is told to ask you to sign in in the Sluse window.

## 0.3.3

**For the administrator**
- **Dependencies updated for published security advisories.** Sluse Gate's
  and the Sluse window's TLS (rustls 0.23.46, rustls-webpki 0.103.17, the
  bundled roots without the distrusted emSign intermediates); Sluse Gate's
  client for tool servers no longer buffers an unbounded answer (rmcp
  3.11); the box's reader of spreadsheets and Office files (calamine 0.38,
  zip 9) no longer panics or allocates without bound on a malformed
  `.xls`. Nothing changes in how Sluse is set up or used. Not run on a
  device yet.

## 0.3.2

**For the person**
- **A lost box screen is said as what it is.** After a Reset from the
  Sluse window, a box whose screen later stopped answering was reported as
  "Your box's system was not reset", although the reset had finished. It
  now says the box closed the connection or is not answering, with Try
  again. The same holds when the open after a Reset fails.

## 0.3.1

**For the person**
- **The console fits a smaller Sluse window.** In a window about 1024
  pixels wide, a page's title and text were squeezed to a word's width
  beside its buttons, a file's path in Record and Copies broke at every
  few letters, and the sources on Work ran out of their boxes. The buttons
  now sit under the text, Record shows a note under its file instead of in
  a column of its own, and the columns are narrower. A source on Work
  shows its name and kind on one line each; Sources has them in full.

## 0.3.0

v0.3: the box's console is Sluse's own program, not a page in a browser.

**For the person**
- **The console in the box is drawn by Sluse itself.** The same pages, in
  the same words: Work, Your artifacts, Copies in the box, Sources, Record,
  About this box. A browser update can no longer leave the box with a blank
  screen, as one did on a test device with 0.2.0. It follows the Sluse
  window's theme within 10 seconds.
- **Firefox stays in the box** for signing in to the AI apps and for links
  they open.
- New words in Record: "Called a tool" and "Listed the tools", which were
  shown as `call` and `tools`.

**For the administrator**
- **The console has no port.** Until now it was a web page on a port in the
  box, 7582, with no sign-in, which any program in the box could use. It is
  gone, and the console makes its calls in its own program. What the port
  allowed is still possible by other routes, because an AI agent runs as
  the box's user: it can delete the copies in the box, start an app, use
  the console's window, and, with the box's certificate, sign the person
  out. None of it widens what can be read. Written in SECURITY.md.
- **`endpoint.consoleListen` leaves the configuration.** Sluse rewrites
  each device's part of the configuration at every open, so nothing is
  needed. Port 7582 is no longer used.
- The package no longer carries `ui\console`, and LOCAL has no console.
- Signing and the connections a Sluse Platform will need move to 0.4.

**Not proven:** the console in the box past one page (it drew in the box
in 0.2.2's test); the line that tells the Sluse window the box is ready,
said by the console now; the sign-in window's flag, which the box's
browser reads; the console joining again after an enrolment. The console
has almost no screen-reader support (GUIDE, Known edges). A new box system
is built for this version.

## 0.2.2

**For the person**
- **A second console tab in the box, "Sluse console (spike)"**: the Work
  page drawn by Sluse's own program instead of the browser, a test of
  whether the console can stop depending on Firefox. It shows the same
  counts and opens the same apps. The browser's console is still there.

**Not proven:** that it draws in the box, which has no graphics card; it
has drawn only on a development machine. A new box system is built for
this version.

## 0.2.1

**For the person**
- **The box's console comes back when its browser ends.** On a test device,
  a box built on 2026-11-02 showed only its top bar: the console's Firefox
  ended a second after it started. It is now started again, and its own
  last lines go to the box's console log, where the administrator reads
  why.

**Not proven:** why that Firefox ended, nor that starting it again keeps
it. A new box system is built for this version.

## 0.2.0

v0.2: tool servers through Sluse Gate, the AI providers' own connectors
read in the tenant, four AI runtimes in the box, Microsoft sign-in opened
by the person, and the clipboard recorded. 0.1.1 to 0.1.15 below hold the
details; this version's own changes follow the summary.

**Since 0.1.0**
- **Tool servers (MCP) as sources**, called as the person, only the tools
  the admin ticks; Sluse Admin adds one step by step (0.1.3, 0.1.7, 0.1.8).
- **Sluse Gate in two halves:** Gate Front, one per box, as LocalService,
  holding no token; Gate Core, as SYSTEM, holding the person's (0.1.2).
- **The AI providers' own connectors** read at Tenant, with an offer to
  turn an app's sign-in off (0.1.3).
- **The runtimes:** Mistral Vibe (0.1.1), its models from the
  configuration (0.1.15); ChatGPT's desktop app (0.1.4); Claude Code and
  Codex held to your organisation's account (0.1.4).
- **Microsoft sign-in, opened by the person**, for five minutes, on by
  default (0.1.9, 0.1.12).
- **The clipboard recorded both ways** (event 2000), into the box only
  when the person pastes (0.1.10).

**Run on a test device:** tool servers as the person; Gate Front as
LocalService; Claude Code's and Codex's pins refusing an outside account;
ChatGPT's app; Claude's Microsoft sign-in through the window; Mistral Vibe
with two models from the configuration; the clipboard's records.

**For the person**
- **A box on an older system takes its update when it is opened**, its
  files kept: when a new Sluse has prepared a new system for the box and
  the box is closed, opening it resets the box's system first. A box that
  is running keeps the offer to reset. Before, the box stayed on its old
  system, and a new setting it could not read kept the window from
  connecting at all.
- **A box that could not connect to Sluse says so at once,** with the
  cause under Details, instead of waiting out the open.
- **Sluse no longer tries again by itself and counts the tries** ("Try 2
  of 20"). While the box opens, Sluse waits for it; once a connection is
  lost or refused, the window says so, and Try again is yours.

**Not proven:** this version's own changes above, not yet run on a
device; ChatGPT's workspace sign-in through the Microsoft window. Code
signing comes in 0.3.

## 0.1.15

**For the administrator**
- **Mistral Vibe's models** in Advanced: Mistral's model ids, and
  optionally one OpenAI-compatible provider with its models (TensorX, say;
  its host under Egress, each person's own key). Without them Vibe offers
  only Mistral Medium 3.5. What Vibe offers, not a limit: the box's user can
  change Vibe's settings; limit the models in Mistral's admin console.
  Review warns when the provider's host is not on the egress list.
- `login.live.com` is out of the Microsoft sign-in window again (catalog
  9): it is the sign-in for personal Microsoft accounts only. ChatGPT signs
  in by its device code.

**Not proven:** not yet run on a device.

## 0.1.14

**For the administrator**
- **Microsoft sign-in, opened by the person** now includes
  `sso.claude.com`, which Claude's sign-in with Microsoft needs, and
  `login.live.com`, for ChatGPT's Continue with Microsoft (taken out again
  in 0.1.15).
- **Mistral Vibe's group** adds `api.mistral.ai` and `chat.mistral.ai`:
  signed in with a Mistral account, Vibe sends its prompts there, Mistral's
  global endpoint, not the EU one.
- Both in catalog 8. Open the deployment in Sluse Admin: Review shows the
  added hosts; publish it again.

**Not proven:** the rest of the sign-in on a device.

## 0.1.13

**For the administrator**
- **Sluse Admin no longer stops after you sign in** with "Cannot read
  properties of undefined (reading 'length')", on a tenant whose
  Conditional Access it can read (Entra ID P1). The Tenant step's reading
  of it shows as intended. Since 0.1.9.

**Not proven:** not yet run on a device.

## 0.1.12

**For the administrator**
- **Microsoft sign-in, opened by the person** is on by default in a new
  configuration: it is the standard way the AI apps sign in. Turned off,
  they fall back to their own device codes or emailed codes. Pair it with
  Conditional Access requiring a compliant device for Office 365 and Sluse
  Gate, and device-code sign-in blocked; Tenant reads whether you have them.

**Not proven:** not yet run on a device.

## 0.1.11

Every text a person or an admin reads, reviewed against one style: one word
for each thing, the account named, no line that adds little.

**For the administrator**
- Sluse Admin says Sluse Gate, not broker; admin and device throughout;
  its error messages end at what to copy and send us.
- The Windows service shows as **Sluse service**.

**For the person using Sluse**
- The first run of Claude Code, Codex and Mistral Vibe says which account
  to sign in with and starts with the sign-in in the box's browser.
- Your Microsoft account by name where a sign-in asks for it, no "work
  account"; dialogs close with **Close**.

**Not proven:** not yet run on a device.

## 0.1.10

**For the administrator**
- **The clipboard is recorded, both ways** (event 2000): each paste into a
  box and each text a box puts on the PC's clipboard, with its size, hash,
  first 40 characters and the Windows account. Always on. The first 40
  characters are company text in the Event Log. The records are the Sluse
  window's word, which runs as the person.
- Prompts are not logged by Sluse: they go from the AI app to its provider.
  GUIDE points to the provider's own audit and compliance logs.

**For the person using Sluse**
- **Text goes into the box when you paste it** with Ctrl+V, Ctrl+Shift+V
  or Shift+Insert, no longer whenever the window comes to the front, so
  something you copied for elsewhere stays out of the box. A paste from a
  menu inside the box pastes the text you last pasted with the keys.

**Not proven:** not yet run on a device.

## 0.1.9

**For the administrator**
- **Microsoft sign-in, opened by the person** (Egress, off by default):
  for signing the AI apps in with your organisation's Microsoft account.
  The box reaches Microsoft's sign-in only while the person opens it from
  the Sluse window, five minutes at a time. Pair it with Conditional Access
  requiring a compliant device for Office 365 and Sluse Gate; Sluse Admin
  says why when you tick it. Catalog 7. **Tenant** now reads whether your
  Conditional Access requires a compliant device and blocks device-code
  sign-in, and says when it cannot (no Entra ID P1).

**For the person using Sluse**
- **Allow a Microsoft sign-in…** in the Sluse bar's More menu, when IT
  turned it on: five minutes in which an AI app in your box can sign in
  with your work account, with a countdown and Close it now. Only for a
  sign-in you started yourself. The sign-in's browser in the box is
  cleared when the five minutes end.
- Links the AI apps open in the box open in a browser of their own, which
  is cleared afterwards.

**Not proven:** not yet run on a device.

## 0.1.8

**For the administrator**
- **Every request to Sluse's service is logged** in
  `C:\ProgramData\Sluse\logs\actions.jsonl`, with the process that sent
  it and how it was answered, and **every way the Sluse window closes the
  box or quits** is logged in the person's `shell.log`, with why. A box
  that closed with no one saying why (seen once, on the first open after
  a system build) now names who asked.
- **Adding a tool server in Sluse Admin is explained step by step.**
  **List its permissions** shows what the server's app offers, with
  Microsoft's descriptions, to pick one that only reads instead of
  guessing its name. A vendor's app that was not in your tenant is said to
  have been added; the consent step names the button and what "Granted"
  looks like; Check again says what it does.

**For the person using Sluse**
- **Close an app's tab in the box**: a middle click on its tab, or
  Ctrl+Alt+W for the one in front. The Sluse console's tab stays. The
  console's Open buttons say so when you point at them.

The box's system is rebuilt on the first open after this update.

**Not proven:** not yet run on a device; the service's process id is read
on Windows only.

## 0.1.7

**For the administrator**
- **A tool server's scope, mistyped,** is refused with the names the
  server's app does offer, so the right one can be picked without the
  portal. Azure DevOps's remote MCP server documents none.
- **Mistral Vibe's and ChatGPT's sign-in hosts** are in their egress
  groups (catalog 6): `auth.mistral.ai` and `v2.auth.mistral.ai`, and
  `auth-cdn.oaistatic.com`,
  where OpenAI's sign-in page gets its styles and scripts. Without them,
  Vibe's sign-in was refused and OpenAI's page showed unstyled with no
  working buttons. Sluse Admin
  shows it as new for a configuration made earlier: publish it again.

**Not proven:** not yet run on a device.

## 0.1.6

**For the administrator and the person using Sluse**
- **A busy button's ring keeps turning** when Windows' animation effects
  are off (Settings, Accessibility, Visual effects). It stood still
  before, which looked as if Sluse had frozen; now it turns slowly.

**For the administrator**
- **Sluse Admin no longer waits in silence** when Microsoft Graph does not
  answer. Each call to Graph now gives up after a minute and says which
  one did not answer, so the step shows a problem you can act on. Before,
  a stalled call (seen at Tenant's "Make or repair") turned for as long as
  the window stayed open.
- **Tenant works again in Sluse Admin.** Reading the AI providers' own
  connectors broke the page while it drew the answer, which left "Reading
  the providers' apps" turning and stopped "Make or repair" before it
  asked Entra anything. An error in Sluse Admin's own page is now shown,
  and written to `shell.log`, instead of leaving a step turning.
- **Turning a provider's app off** says why when Entra refuses it; the
  reason was lost before. **Review** names a change to the AI runtimes'
  organisations (Advanced); changed alone, it read "Nothing changed".

**Not proven:** not yet run on a device.

## 0.1.5

**For the administrator and the person using Sluse**
- **Sluse's new mark**: the ring with the storm inside it, without the
  breakers. In the Sluse window, the Start menu, the taskbar, the tray,
  the console and the README, and now also for Sluse in Installed apps,
  which showed Windows' default icon before. Nothing else changes.

**Not proven:** not yet run on a device.

## 0.1.4

**For the administrator**
- **The AI runtimes' organisations** (Sluse Admin, Advanced): your
  ChatGPT workspaces and your Claude organisation. In the box, Claude Code
  signs in only to that organisation, and Codex only with ChatGPT, to
  those workspaces. The runtimes enforce this from their own managed
  settings, which Sluse writes; Sluse does not check the accounts itself.
  An account outside your organisation is not your company's.
- **ChatGPT's desktop app in the box**, beside Claude: OpenAI's Linux
  preview, from the Codex egress group, which now also lists its hosts
  (`ws.chatgpt.com`, `cdn.openai.com`, `persistent.oaistatic.com`). Sluse
  Admin shows them as new for a configuration made earlier; publish it
  again to apply them. It adds about 1.7 GB to the box's system. The
  ChatGPT workspaces above hold it too, as it is OpenAI's Codex app;
  whether its plain chat obeys them is not documented.

**For the person using Sluse**
- **ChatGPT** among the console's Open buttons. Sign in once, through
  Firefox in the box.

**Not proven:** not yet run on a device.

## 0.1.3

**For the administrator**
- **Tool servers as sources.** A source of the new kind `mcp` is an MCP
  server over HTTPS that accepts an Entra token: Sluse calls it as the
  signed-in person, with the delegated scope you name, using the MCP
  version you name. Its `scope` lists the tools the agent may call, at
  least one; list only tools that read. Arguments can be fixed per tool
  (`pins`); the agent does not see them.
- **Sluse Admin adds a tool server**: Sources, Add a source, Tool server.
  Give its address and the permission Sluse asks for; Sluse Admin adds
  that permission to Sluse's app, waits for your admin consent in the
  portal as it does for Graph's, then reads the server's tools as Sluse's
  app and keeps the MCP version it answers. Tick the tools, fix arguments
  if you want. Running Tenant setup again keeps these permissions.
- **The AI providers' own connectors**, at Tenant: Sluse Admin reads
  whether Claude's Microsoft 365 apps and ChatGPT's app are open in your
  tenant, their consent, and whether users may consent for themselves, and
  can turn an app's sign-in off in Entra if you choose. Signing in to Sluse
  Admin now also asks `Policy.Read.All`, to read that consent setting.
- In the Event Log, a tool call is **1700** (refused 1701, failed 1702);
  a tool list that could not be had is 1801 or 1802.

- **Uninstalling leaves your own port reservations.** Sluse removes only
  the reservations it made.

**For the person using it**
- **A file share that comes back needs no reopen.** If a share could not be
  reached when the box opened (off the VPN, say), Sluse tries it again
  when it is next asked, at most every 30 seconds.
- **A large copy no longer fails at two minutes.** It takes as long as it
  takes while data keeps arriving.
- The agent sees each allowed tool as its own, named
  `<source>__<tool>`. Each answer is saved in the workspace and shown to
  the agent as untrusted data, as a file is; it can be named as a source
  of what is published. The console counts it as let in.

**Not yet proven on a device:** tool servers as a whole, against a real
server and a real Entra scope.

## 0.1.2

**For the administrator**
- **Sluse Gate** is the new name for what ran beside each box (the
  "broker"), and it is now two processes. **Gate Front**, one per box,
  runs as LOCAL SERVICE with no token and is the only part the box can
  reach: its TLS, every request it sends, and its egress proxy. **Gate
  Core** runs as SYSTEM, holds the person's sign-in and reads the sources
  as them; it no longer listens on the network. In Task Manager:
  `sluse-gate-front.exe` and `sluse-gate-core.exe`.
- The firewall rule is now **"Sluse boxes: Sluse Gate (host-only)"** and
  names `sluse-gate-front.exe`. An older rule, "Sluse boxes: broker and
  proxy (host-only)", can be deleted.
- Sluse's app registration is now looked for as **"Sluse Gate"**. Rename
  an existing "Sluse broker" app in Entra (Branding & properties, Name)
  before running Tenant setup again, or setup makes a second app.
- In the Event Log, records Sluse Gate writes say `"writer":"core"`; the
  preflight's blocking checks are called **required** checks.
- Gate Front's own log is `logs\front.log` in Sluse's data folder.

**For the person using it:** nothing changes.

**Not yet proven on a device:** Gate Front's start as LOCAL SERVICE, and
everything else in this version; it is built and tested on the
development machine only.

## 0.1.1

**For the administrator**
- **Mistral Vibe** as a fourth runtime in the box, for teams that want an
  EU vendor's agent. Tick its egress group, **Mistral Vibe**, in Sluse
  Admin: it is off by default, and takes whatever the box sends it, as the
  other AI providers' groups do. Vibe uses Mistral's EU endpoint. Use an
  organisation plan whose inputs Mistral does not train on.
- Sluse Admin's egress catalog is version 4. Until a deployment is
  published again, the device's posture says its catalog is older; nothing
  changes in its egress until then.
- Vibe comes from PyPI when the box's system is built, so the Python
  packages group must be on then. Without it the box is built without Vibe,
  and its button says so. **Codex the same:** with its group off, the box
  is now built without Codex; before, the build failed.
- `THIRD-PARTY-NOTICES.txt` in Sluse's install folder: the licences of the
  third-party code in Sluse's programs, which 0.1.0 left out.

**For the person using it**
- **Mistral Vibe** in the console's Open bar, in its own tab. Its first run
  says how to sign in: open the address it shows in your browser on
  Windows; Vibe carries on by itself.

**Not yet proven on a device:** Mistral Vibe, and whether Vibe's default
model is served on Mistral's EU endpoint. A box made before 0.1.1 gets
Vibe at its next Reset, which moves it onto the new system and keeps its
files.

## 0.1.0 — the pilot release

The first release, for a small group of pilot companies. Not signed: check
`Sluse.msi` against `SHA256SUMS`.

**For the administrator**
- Sluse Admin makes Sluse's Entra app registration (a public client, no
  secret or certificate), picks the sources and their folders, the egress
  groups and the box's settings, and publishes the deployment to Intune.
- Sources: SharePoint and Teams libraries, SMB shares, each person's
  OneDrive `Sluse` folder, and a local Sluse Inputs folder.
- The Sluse Event Log: one event for every file let in, refused or
  published, and for each sign-in, volume alert and refused host.
- A default-deny egress proxy on the PC; the AI providers on by default,
  package hosts that take uploads off.
- An App Control policy for Sluse Artifacts, shipped for you to deploy.

**For the person using it**
- Sluse opens a box on the PC, built there on first use, with the Sluse
  console, Claude Desktop, Claude Code and Codex.
- The agent reads and fetches files through Sluse's tools, and publishes
  into Sluse Artifacts with the sources it used.
- Close, Reset (keeps your files) and Wipe; Light and Dark.

**Not yet proven on a device:** that the Sluse log takes writes from
SYSTEM only, the App Control policy, the check that the Windows user and
the signed-in user are the same person, Conditional Access cutting off a
box, and Codex. The known edges are in [GUIDE.md](GUIDE.md#known-edges).
