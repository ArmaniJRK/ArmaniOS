# CHANGELOG — ArmaniOS / kernel ROBIN

[Wersja polska](CHANGELOG.md)

All changes in the repository from the beginning, from newest to oldest. Each entry corresponds to one commit; the hash lets you find it in `git log`. Project rule: **after every commit we add an entry at the top of this file** (a new version of the ROBIN kernel or a commit without a version bump), and we always create `README.md` from scratch as a description of the system as a whole, rather than appending a section per commit.

## CI fix: test-agents-access — 2026-12-20 (no version bump, ROBIN 8.5)

- **Cause of the GitLab pipeline failure** (`Makefile:185`,
  after `agents user test` OK and `id`): the test pattern
  `uid=1000(armani)` was treated as a regex, so the parentheses
  formed a group and did not match the literal `id` output;
  fixed to `uid=1000\(armani\)` (as in the usermode test).
- **Second test bug:** after `sudo agents grant local off`
  a denial was expected for `git status`, but that is a read
  command which must keep working after the grant expires.
  The test now checks reading (`git status` OK) and writing
  (`git commit` denied, "uprawnienia tymczasowe wygasly").
- **Kernel:** a manual `agents grant <nazwa> off` expires the
  grant also without RTC/NTP (previously, without a clock,
  `grant_expired` returned false despite `off`).
- **Tests:** warning-free x86_64/ARM/ARM64 build,
  `make test-agents-access` PASS in QEMU (51 commands),
  `check_help.py`, `check_full.py`, `git diff --check`.

## English versions of README, CHANGELOG and release notes — 2026-12-20 (no version bump, ROBIN 8.5)

- **New files:** `README.en.md` and `CHANGELOG.en.md` — full
  English translations (same line and heading counts as the
  Polish versions, commands/proper names/hashes unchanged) and
  `linux/release-notes.en.md`. Language links at the top of the
  README and CHANGELOG in both versions.
- **ISO:** `linux/build-iso.sh` puts `release-notes.en.md`
  in the ISO root (sum in `iso.sha256`), in
  `/usr/share/doc/armanios/` in the installed system and next to
  the ISO with the whole-ISO SHA256 appended — the same as the
  Polish version. The Polish release notes mention the English
  version.
- **Rule in `AGENTS.md`:** whenever the Polish README/CHANGELOG/
  release notes change, the English version is updated too.
- **Tests:** `sh -n linux/build-iso.sh`, `DRY_RUN=1` amd64 ISO
  plan, `check_help.py`, `check_full.py`, `git diff --check`.
  The ISO was not rebuilt in this stage — the English release
  notes will enter the next ISO build.

## ROBIN 8.5: agents in the kernel and as users, learning from experience — 2026-12-20

- **Dual agent identity:** agents remain built into
  the ROBIN kernel (the `kernel/agents.c` registry, AgentOS,
  self-learning in the kernel) and at the same time are
  `agent-<nazwa>` users (uid 2000+, type agent, not human, no
  password/sudo/login) - one identity, two views, not
  two persons. The new `agentos identity` command (alias
  `tozsamosc`) and `armani-agents identity` print the mapping
  kernel:<agent> = user agent-<nazwa> with episodes
  and domain coverage; `agents user list` and the AgentOS status
  say this outright, the agent/human boundary is unchanged.
- **Teaching other agents from experience:** an agent that has
  already done something (a success in a domain) teaches those who
  have not done it yet (attempts=0 in the domain). Every
  success goes into the shared experience registry (mentor,
  domain, command, note, counter, how many were taught; kernel
  RAM ring 32, Linux `experience.json`), a newcomer gets
  domain Q +10/+0.010 once per entry (without falsifying attempts
  and successes, without changing permissions), and before the first attempt
  at the same command, a mentor's hint
  (`agentos_experience_hint` in `agent_exec`). List:
  `agentos learn experience|doswiadczenie|mentor`,
  `armani-agents learn experience`; manual sharing
  requires the mentor's own success: `agentos learn share
  <agent> [dziedzina]` (an agent only with its own experience).
- **Tests before ISO and commit:** kernel build x86_64/ARM/
  ARM64 without warnings, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN of the ISO
  amd64 plan, `git diff --check` OK, Linux test on temporary
  state: a local success in git created an experience entry,
  taught 9 newcomers (Q +0.010, attempts still 0), share without
  a success rejected, identity PASS. **`make test-agentos`
  PASS in QEMU (50 commands)**, including the new identity/learn
  share/learn experience; along the way old test patterns were fixed
  (policy, mkfs before mount, jezyki refusal,
  -help), the Python template without a semicolon (armash split
  the command) and the getit agentos 8.5 package checksum.
  The ISO was not rebuilt at this stage - the overlay will go into
  the next ISO build.
- README updated as the whole system to ROBIN 8.5.

## ROBIN 8.4: agent scripts and compilation, learning from mistakes — 2026-12-20

- **Agents create scripts and compile programs:** `agentos code
  langs|create <agent> <jezyk> [nazwa]|compile|run <agent>
  <jezyk>|teach|lessons|test` (alias `agentos skrypt`).
  Create writes the agent's script on JRK via `kod write`
  (`kod` permission), compile/run executes the language command
  (`jezyki` permission) - every step through `agent_api_run`
  of the named agent: per-agent permissions, SELinux, audit
  and self-learning (jezyki/kodowanie domains). Libraries:
  crosslib/libs and the agent's library; package repositories:
  getit/pip/cargo/npm/gem under the
  `getit`/`biblioteki` permissions.
- **Programming in all languages:** a registry of 11 kernel languages
  - armash/sh, Python, Cython, C (Cython translator
  + crosslib ABI), Rust, Kotlin, Ruby, JavaScript, Node.js,
  Java, HTML/CSS/JS (honestly userspace subsets of the
  Brave engine). The Linux release `armani-agents code` has 16 languages
  with real Debian compilers/interpreters
  (gcc/g++, python3+pip, rustc+cargo, go, javac, kotlinc,
  node+npm, ruby, perl, php, lua, sh; packages added to the ISO
  in groups with `|| true`, a missing package on a platform does not break
  the build, `code langs` shows BRAK of the tool), files
  in `/var/lib/armani-agents/code/<agent>/` (0700, account
  agent-<nazwa>), a half-year grant and audit.
- **Teaching other agents from mistakes:** if one agent
  encounters a problem or makes a mistake, it teaches the rest - every
  error/refusal/unknown command goes into the shared lessons registry
  (teacher, domain, command, note, counter;
  kernel RAM ring 32, Linux `lessons.json`), the domain Q
  of the other agents drops by 15/0.015, and before repeating
  the same command another agent gets a warning with the lesson
  (`agentos_lesson_warn` in `agent_exec`). List: `agentos
  learn lessons`, a manual lesson: `agentos code teach <agent>
  <dziedzina> <notatka>`. Lessons do not change permissions.
- **Tests before ISO and commit:** kernel build x86_64/ARM/
  ARM64 without warnings, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN of the ISO
  amd64/arm64/armhf plan, `git diff --check` OK, Linux test on
  temporary state: code create/compile/run Python, C
  and sh PASS, a Python syntax error created a lesson, and another
  agent (qwen) got a warning before the same command
  and compiled correctly; the gcloud/repo/git version patterns
  in CI tests were made independent of the ROBIN number
  (`[0-9]+\.[0-9]+`). New cases added to
  `test-agentos`, but QEMU is unavailable in this environment
  (no qemu-system-x86_64). The ISO was not rebuilt at this stage
  - the compilers and overlay will go into the next
  ISO build.
- README updated as the whole system to ROBIN 8.4.

## ROBIN 8.3: agent as a user, own API key — 2026-12-20

- **Alias and the agent/human boundary:** every agent is a separate
  system user `agent-<nazwa>` (uid 2000+, type
  agent, not human). A human is root/armani (type human,
  `id` shows the type), an agent has a locked password, no sudo
  and the shell `/usr/sbin/nologin`, so it does not log in interactively:
  `su agent-<nazwa>`, `passwd agent-<nazwa>` and `useradd
  agent-...` are rejected, the `agent-` prefix is reserved,
  `/etc/passwd` shows the type in GECOS and nologin. List/test:
  `agents user list|show [nazwa]|test`, Linux
  `armani-agents user list|show|test` (accounts created in the ISO
  build, hidden in LightDM/AccountsService, home and API key directory
  0700 per agent).
- **Generating an API key as a user:** an agent itself generates
  its own ArmaniOS API key for the system's programs/applications/services
  — kernel: `sudo agents exec <nazwa> agents api key
  generate`, Linux: `sudo -u agent-<nazwa> armani-agents api
  key generate`. Generation works only from that agent's account
  (human/root and another agent: refusal), requires the api
  permission and a valid grant, the `aos_agent_<nazwa>_...` key is shown
  once, the system keeps only SHA-256, generations and a half-year
  expiry (182 days), audit without the key; `agents api key
  status|revoke`. Honestly: this is a key for ArmaniOS services, not
  an account with a provider — GitHub/GitLab/gcloud/LLM keys are still
  set by a human.
- **Tests before ISO and commit:** kernel build x86_64/ARM/
  ARM64 without warnings, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN of the ISO
  amd64 plan, Linux test on a real temporary account
  agent-local uid 2000 nologin (generate as agent PASS,
  status hash PASS, generate as root refusal PASS; the test
  account was removed); new cases added to
  `test-agents-access`, but QEMU is unavailable in this environment
  (no qemu-system-x86_64). The ISO was not rebuilt at this stage
  - the agent-<nazwa> accounts will go into the next ISO build.
- README updated as the whole system to ROBIN 8.3.

## ROBIN 8.2: PGP, API keys, repo/internet, half-year grant — 2026-12-20

- **PGP of every agent:** kernel `agents pgp list|show|test`
  (SHA-256 fingerprint and Ed25519 signature on the agent's key pair;
  honestly without OpenPGP packets in the kernel), Linux release
  real GnuPG per agent (`armani-agents pgp list|show|test`,
  Ed25519 + cv25519 subkey, valid 182 days, private only
  in the agents' state 0700); the `gnupg` package in the ISO.
- **API keys of programs/applications/services:** new permission
  `api`, a registry of services github/gitlab/git-repo/gcloud/openai/
  claude/gemini/grok (`agents api list|status|use`,
  `armani-agents api list|status|use`). An agent uses a key
  set by a human (RAM/env, never repo/ISO/log);
  it does not generate accounts and keys with a provider - account, payment
  and human consent.
- **Repo and internet:** the `internet` permission (curl/wget/DNS/
  TLS/Brave/API) alongside `siec`; GitLab/GitHub/git-repo via git,
  a human token and the agents' SSH/PGP keys, in the ISO `gh`/`glab`
  when the package is in Debian (its absence does not break the build), gcloud
  token/OS Login as before; the `agents access` matrix shows
  api/pgp/internet.
- **Temporary permissions for half a year:** by default 182 days from
  granting (`agents grant list|show`, Linux `grant.json`);
  after expiry only read/help, the rest refusal with audit
  in `agent_exec` and the library gate, renewal only by a human
  (`sudo agents grant <nazwa|all> pol-roku|off`, SELinux
  agent_mgmt). Without RTC/NTP the date is unknown, without guessing.
- **Tests before ISO and commit:** kernel build x86_64/ARM/
  ARM64 without warnings, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN of the ISO
  amd64 plan, Linux test on temporary state (grant list/off/
  pol-roku, api list, pgp test local with real GnuPG PASS);
  new cases added to `test-agents-access`, but QEMU
  is unavailable in this environment (no qemu-system-x86_64).
  The ISO was not rebuilt at this stage - the overlay changes will go into
  the next ISO build.
- README updated as the whole system to ROBIN 8.2.

## ROBIN 8.1: self-learning of agents for everything — 2026-12-20

- **24 domains instead of only chess/Snake:** health,
  security, agents, languages, libraries, cloud, git,
  chess, snake, resources, network, files, disks, packages, gui,
  multimedia, browser, communication, coding, data,
  devices, virtualization, llm and system. Every agent has
  separate Q/attempts/successes for each domain and shared
  EMA/Elo; queue selection UCB/epsilon-greedy first tries
  untried domains.
- **Every agent command teaches the profile:** `agents exec`,
  `agent_api_run` and the Python/C libraries are classified into
  a domain; success +1, draw/partial result 0, error, permission
  refusal, lockdown and unknown command -1. Commands controlling
  learning/the queue are not counted twice. A chess result teaches
  the chess domain (besides TD weights), Snake the snake domain,
  `optimize` audits their own domains, `agentos llm` the llm
  domain. Self-learning still does not change permissions.
- **Report and saving:** `agentos learn raport|agent <nazwa>`
  shows domain coverage, `learn reward <agent>
  <dziedzina> ok|remis|fail`; JRK saving format 2 (24 domains,
  eco batch every 16 observations/at the end of a series), format 1
  (8 domains) migrated on reading.
- **Linux release:** `armani-agents learn
  raport|agent|train|reward` with the same 24 domains in
  JSON (migration of old chess weights), UCB training with light
  safe checks of each domain, learning from
  `llm chat|pull`, `optimize`, `sysinfo`, chess and Snake;
  the daemon at low load trains domains instead of playing
  only games. Honestly: these are Q/EMA/Elo profiles from action
  results, not LLM weight fine-tuning or a neural network.
- **Tests before ISO and commit:** kernel build
  x86_64/ARM/ARM64 without warnings, `check_help.py` OK
  (263 programs, 277 man), `check_full.py` OK (263/263),
  `sh -n` + DRY_RUN of the ISO amd64 plan, Linux script test on
  temporary state with migration of old weights (`learn train 24`,
  raport, agent, reward remis, status) PASS; new cases
  added to `test-agentos`, but QEMU is unavailable in this
  environment (no qemu-system-x86_64 in PATH). The ISO was not
  rebuilt at this stage - the overlay changes will go into the next
  ISO build.
- README updated as the whole system to ROBIN 8.1.

## ROBIN 8.0: full LLM models of agents — 2026-12-20

- **Local models (open weights):** the Linux amd64/arm64 release has
  the **Ollama** runtime (official tarball in the ISO, systemd service
  `ollama`, models in `/var/lib/armani-agents/ollama-models`).
  Assignments: `llama`->`llama3.2:3b`, `mistral`->`mistral:7b`,
  `qwen`->`qwen2.5:7b`, `deepseek`->`deepseek-r1:7b`,
  `local`/`operator`->`qwen2.5:3b`. The full weights are downloaded once by
  `armani-agents llm pull [agent|all]` (several GB/model, deliberately
  we do not pack them into the ISO), conversation `armani-agents llm chat
  <agent> <prompt>`, status `llm list|status`.
- **Closed models via API:** `claude` (Anthropic Messages),
  `gemini`/`grok`/`codex` (OpenAI-compatible: Google/xAI/OpenAI)
  with the user's key in an environment variable
  (`ANTHROPIC_API_KEY`/`GEMINI_API_KEY`/`XAI_API_KEY`/
  `OPENAI_API_KEY`); keys never in repo/ISO. There are no Claude/Gemini/
  Grok/GPT weights in the ISO or kernel - they are closed. Model names
  and API addresses: `/etc/armani-agents/llm.json`.
- **ROBIN 8.0 kernel:** `agentos llm` - an agent->model registry and
  honest status (the kernel does not load LLM weights, inference in Linux/
  API); an entry in the agentos help and a QEMU test.
- **Platforms:** armhf/riscv64 without the Ollama binary - agents only
  via API (the ISO plan DRY_RUN prints this).
- **Tests before ISO and commit:** `armani-agents llm list|status|
  chat` on an Ollama/API mock (local, Anthropic, OpenAI-compat,
  no key), kernel build x86_64/ARM/ARM64 without warnings,
  check_help/check_full OK, `sh -n` + DRY_RUN ISO amd64/armhf;
  QEMU test (`agentos llm` added to test-agentos) unavailable in this
  environment - no qemu-system in PATH. The ISO was not rebuilt at this stage -
  Ollama will go into the next ISO build.
- README updated as the whole system to ROBIN 8.0.

## Tidying the repo: amd64 folder moved to arch/amd64 — 2026-12-20

- **Move:** `amd64/` (the amd64 ISO build wrapper) moved
  to `arch/amd64/` (`git mv`, history preserved), alongside `arch/x86_64/`,
  `arch/arm/` and `arch/arm64/` — all architectures in one place.
- **Paths:** the `arch/amd64/build-iso.sh` wrapper now calls
  `../../linux/build-iso.sh amd64`; references fixed in README
  (the Linux release section and repository structure, README as a whole)
  and in `docs/INSTALACJA-PLATFORMY.md` and `docs/INSTALACJA-AMD64.md`.
  Historical CHANGELOG entries with the old path remain unchanged.
- **Tests:** `DRY_RUN=1 arch/amd64/build-iso.sh` prints the amd64
  ISO build plan (exit 0), `sh -n` of both scripts OK, `check_help.py` OK
  (263 programs, 277 man), `check_full.py` OK (263/263),
  `make test-platforms` PASS (12 QEMU commands), `git diff --check` OK.
  Without a kernel version bump (ROBIN 7.9), ISO not rebuilt —
  only a repo layout change, image content unchanged.

## ROBIN 7.9: agents improve the system (eco), agents' Snake — 2026-12-20

- **AgentOS optimize (as few resources as possible):** `agentos optimize [n]`
  (aliases `ulepsz`/`eco`/`zasoby`) — every enabled agent tries
  a cheap audit (`monitor`/`info`/`uptime`/`agents access`/
  `security status`) through `agent_api_run` (permissions/SELinux/
  audit), cost measured in result bytes, success teaches the profile
  (health goal). Eco mode ON by default: learning is saved to JRK
  once per tick/run/optimize/snake series instead of every tick (a counter
  of saved writes in `agentos status`), tick result buffer
  512 B instead of 4096 B. Honestly: optimize applies and measures
  savings and audits, it does not rewrite system code.
- **Agents' Snake:** `agentos snake turniej [max]` (every enabled
  agent plays on its own), `agentos snake <agent> [max]`, `snake auto
  [agent] [max]`, `snake test`. Board 24x14, fixed buffers, zero
  allocations, step limit (default 600, max. 2000); BFS to
  food avoiding the body and flood-fill when there is no path, every
  third agent by name hash plays greedily (Manhattan) — different
  styles and results. Statistics (games/best/total) in the agent's
  profile (RAM), reward to self-learning of the chess goal. A human still plays
  ordinary `snake` with WASD/arrows.
- **Linux eco release:** `armani-agents optimize` (RAM/load/
  disk audit, safe tweaks), `armani-agents snake [rundy]`
  (tournament of all agents, snake weights in JSON, migration
  of older weights), the daemon plays chess/snake only at load
  lower than the number of CPUs (otherwise it skips the cycle), Conky resource
  widget every 2 s instead of 1 s, sysctl overlay
  `etc/sysctl.d/99-armanios-eco.conf` (`vm.swappiness=10`,
  `vm.vfs_cache_pressure=50`), release-notes updated.
- **Tests before ISO and commit:** build without warnings x86_64/ARM/
  ARM64, `check_help.py` OK (263 programs, 277 man),
  `check_full.py` OK (263/263), `make test-agentos` PASS
  (31 QEMU commands, including optimize/snake turniej/snake auto),
  `make test-qemu` PASS x86_64/ARM/ARM64, `sh -n` + `DRY_RUN=1`
  of the ISO amd64/arm64 plan, `git diff --check` OK; Linux
  `armani-agents snake/optimize` tested locally
  (snake results 300-470). The amd64 ISO was not rebuilt at this stage
  — the overlay changes will go into the next ISO build.
- README updated as the whole system to ROBIN 7.9.

## CI fix: test-gcloud after bumping ROBIN to 7.8 — 2026-12-20

- **Cause of the GitLab pipeline failure** (`test-gcloud`,
  `Makefile:167 Error 1`): `gcloud version` reports
  the kernel version (`KERNEL_VERSION` = 7.8), and the QEMU test
  expected a hard-coded `gcloud 7.7`. The same bug was waiting
  in `test-gitrepo` (`repo version 7.7`) and
  `test-agents-access` (`git version 7.7`).
- **Fix:** version patterns in
  `tools/test_kernel_features.py` independent of the release
  number (`gcloud 7\.[0-9]+`, `repo version 7\.[0-9]+`,
  `git version 7\.[0-9]+`) — the next ROBIN bump will not
  break CI. README updated as a whole (CI test
  list complete).
- **Tests locally PASS:** `check_help.py` OK (263/277),
  `check_full.py` OK (263/263) and the whole CI set:
  test-qemu (x86_64/ARM/ARM64), interrupts, usermode,
  browser, appclass, languages, media, full, security,
  crosslib, gcloud, gui, gitrepo, agents-access, agentos,
  platforms. The `boot-memory` job in CI still `allow_failure`
  (the GitLab runner does not boot a disk image via BIOS).

## ArmaniOS amd64: original icons, Wine, screen, ISO — 2026-12-20

- **1. Original icons:** native Debian package icons
  (Audacious/GOM, GNOME Disks, Mousepad, Ristretto, GNOME
  Clocks, Remmina, Midnight Commander, Xarchiver, Gufw,
  HardInfo, Synaptic, Calamares, nsnake, XBoard, Conky, micro)
  and the original logos of ChatGPT, Gemini, Grok, Muse, Proton
  Mail, Atom, Rufus, GOM and Wine
  (`linux/overlay/usr/share/pixmaps/armani-*.png`, absolute
  paths in `.desktop`, copies in hicolor 128x128).
- **2. Wine:** `wine` + `winetricks` on every platform,
  on amd64 the i386 architecture and `wine32:i386` (Windows
  32/64-bit `.exe` programs); the Wine icon on the desktop opens
  `winecfg` (37 icons in total). Verified in the ISO:
  `wine-10.0 (Debian 10.0~repack-6)`.
- **3. Screen:** `docs/iso-amd64-lxde.png` from booting the new ISO
  in QEMU: LXDE, white eel wallpaper, Conky resource widget
  on the right, original icons visible on the desktop.
- **4. ISO:** rebuilt (1.8 GB, Wine enlarged the image),
  tests before ISO and commit: `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + `DRY_RUN=1`,
  validation of 37 `.desktop` files; QEMU boot to LXDE,
  `systemctl is-system-running` = running, 37 icons.

## ArmaniOS amd64: release-notes.md and iso.sha256 in the ISO — 2026-12-20

- **`release-notes.md` in the ISO root** (source
  `linux/release-notes.md`: amd64 image contents, live account,
  verification, limitations) and a copy in the installed
  system `/usr/share/doc/armanios/release-notes.md`
  (via rootfs/Calamares).
- **`iso.sha256` in the ISO root** with SHA256 sums of the live payload
  (`live/filesystem.squashfs`, `live/vmlinuz`, `live/initrd.img`,
  `release-notes.md`), verifiable from the mounted image
  via `sha256sum -c iso.sha256`. Honestly: the sum of the whole ISO
  file cannot be put inside the same ISO (adding
  a file changes the sum), so `linux/build-iso.sh` writes it
  next to the image in `ArmaniOS_amd64.iso.sha256` (a copy of `iso.sha256`,
  just the file name, works in the download directory) and appends it
  to the external copy of `release-notes.md` for the release.
- **Tests before ISO and commit:** `sh -n linux/build-iso.sh`,
  `DRY_RUN=1` of the build plan, `check_help.py` OK (263 programs,
  277 man), `check_full.py` OK (263/263), `git diff --check`.
  The amd64 ISO rebuilt and booted in QEMU to LXDE, ISO contents
  verified by listing and `sha256sum -c` on the payload.

## ArmaniOS amd64: screen of the LXDE desktop with application icons — 2026-12-20

- **Screen `docs/iso-amd64-lxde.png` replaced** with a screenshot
  from booting the ISO in QEMU after the LXDE session fully loaded:
  36 application icons are visible (32 from the ROBIN desktop + Aptitude,
  Edytor tekstu, Zdjecia and Zasoby), the white eel wallpaper
  and the Conky resource widget. The earlier screenshot was taken before
  pcmanfm drew the icons under TCG load.

## ArmaniOS amd64: resource widget, GUI applications from the repo and library stacks — 2026-12-20

- **Resource widget on the right side of the LXDE desktop (Conky):**
  clock with date, CPU/RAM charts and bars, disk, network
  (download/upload) and the heaviest processes; autostart
  with the session (`etc/skel/.config/autostart/armanios-zasoby.desktop`,
  configuration `etc/skel/.config/conky/conky.conf`), the Zasoby
  icon on the desktop to restart it.
- **All GUI applications from the ROBIN desktop on the LXDE desktop:**
  36 `.desktop` icons (Terminal, Dyski, Siec, Agenci, Brave,
  VLC, GIMP, GOM Audio, Remmina, PuTTY, Midnight Commander,
  Szachy, Snake, Zegar, Rufus, Gemini/Grok/Muse/ChatGPT/
  Proton Mail via `armani-webapp` and the rest), each
  launches a real Debian program; counterparts named
  honestly in the Comment field. The loading logo and white eel
  wallpaper unchanged.
- **GUI stacks and libraries downloaded from Debian:** Conky, FFmpeg
  + GStreamer (plugins-base/good/libav), mpv, ImageMagick,
  File Roller, p7zip, GParted, Baobab, GVFS/Tumbler/
  ffmpegthumbnailer, Mesa/Vulkan, CUPS + system-config-printer,
  Simple Scan, Blueman/BlueZ, Noto fonts; fixed the chroot
  TMPDIR (`env -u TMPDIR`), because of which ssl-cert/cups did not
  configure during the ISO build.
- **Tests before ISO and commit:** `check_help.py` OK
  (263 programs, 277 man), `check_full.py` OK (263/263),
  kernel build without warnings, validation of `.desktop` icons,
  amd64 ISO rebuilt (1.3 GB, SHA256 in the .sha256 file)
  and booted in QEMU: LXDE autologin, `lxsession`/`pcmanfm`/
  `conky` work, 36 icons in ~/Desktop, `systemctl
  is-system-running` = `running`, Brave starts (process
  verified via SSH; the window did not manage to show
  in the screen under TCG), desktop screen with the resource widget
  in `docs/iso-amd64-lxde.png`. Honestly: Calamares installation
  on a real laptop still requires confirmation
  on hardware, image without a Secure Boot signature.

## ArmaniOS amd64: white eel wallpaper and applications on the LXDE desktop — 2026-12-20

- **Desktop wallpaper:** white eel on a dark green background
  (`linux/overlay/usr/share/backgrounds/armanios/bialy-wegorz.jpg`,
  1920x1080) set in PCManFM/LXDE
  (`etc/skel/.config/pcmanfm/LXDE/desktop-items-0.conf`),
  XFCE (`xfce4-desktop.xml`) and the LightDM login screen.
- **Applications on the LXDE desktop:** Brave, VLC, GIMP, Terminal,
  Pliki, Edytor tekstu, Zdjecia, Aptitude, Ustawienia,
  Agenci ArmaniOS and the Calamares installer (11 `.desktop` icons
  in `etc/skel/Desktop/`).
- **ISO build:** `linux/build-iso.sh` copies the whole `etc/skel`
  (desktop + LXDE/XFCE configuration) to the `armani` account, not
  only `Desktop` — otherwise pcmanfm started with a black background
  and without icons; also fixed `chmod 755,g-s` to `chmod 755`
  (the host rejected the old notation and the build failed).
- **Tests before ISO and commit:** `check_help.py` OK
  (263 programs, 277 man), `check_full.py` OK (263/263),
  kernel build without warnings, `DRY_RUN` of the ISO plan, validation
  of `.desktop` icons. The amd64 ISO rebuilt and booted in QEMU
  to LXDE: `lxsession`/`pcmanfm` work,
  `systemctl is-system-running` = `running`, desktop screen
  with wallpaper and icons in `docs/iso-amd64-lxde.png`. Honestly:
  Calamares installation on a real laptop still requires
  confirmation on hardware, image without a Secure Boot signature.

## ArmaniOS amd64: LXDE fix in the ISO (dbus/session, without a ROBIN kernel bump) — 2026-12-20

- **Cause of the failing LXDE found and fixed:** the build
  host has `umask 0007` and a setgid home directory, so
  debootstrap and `cp -a` of the overlay created `/etc`, `/usr`, `/var`
  as `2770 root:nogroup`. In the live image dbus (the
  `messagebus` user), LightDM and the user session had no access
  to the filesystem: `dbus.service` failed, NetworkManager
  and wpa_supplicant after it, and the system ended up on tty1.
- **Fix in `linux/build-iso.sh`:** the whole build under
  `umask 022`, normalization of permissions of the rootfs main
  directories and everything from the overlay (directories 755, files 644,
  `armani-agents` 755; private package paths unchanged),
  explicit `default.target=graphical.target` and a symlink
  `display-manager.service` in `graphical.target.wants`,
  `TMPDIR` in the build directory (the host's small tmpfs `/tmp` broke
  `grub-mkrescue`).
- **LXDE is supposed to be there and is:** LightDM logs the `armani`
  account in automatically straight into the LXDE session
  (`autologin-user`/`autologin-session` in the overlay; XFCE still
  selectable). The amd64 ISO rebuilt and booted in QEMU:
  dbus works, `systemctl is-system-running` returns `running`,
  `lightdm`, Xorg, `lxsession`, `openbox`, `lxpanel` work;
  desktop screen in `docs/iso-amd64-lxde.png`. Honestly:
  Calamares installation on a real laptop still requires
  confirmation on hardware, image without a Secure Boot signature.

## ROBIN 7.8: support for other ARM/arm64/armhf/riscv64 platforms — 2026-12-20

- **Platform registry in the kernel** (`platform`/`platforms`
  `list|show <arch>|current|test`, `kernel/platform.c`,
  userspace classification, `-help`/`man` — 263 `/bin` programs,
  277 man pages): a single source of truth about support for amd64
  (x86_64), arm64 (aarch64), armhf (ARMv7), riscv64 and i386 —
  the ROBIN kernel, the installable Linux release, the browser
  and boot of each platform, name aliases. New test
  `make test-platforms` (also in GitLab CI).
- **Multi-platform installable Linux release**
  (`linux/build-iso.sh <amd64|arm64|armhf|riscv64>`, the shared
  overlay moved to `linux/overlay/`,
  `amd64/build-iso.sh` as a compatibility wrapper): Debian 13,
  LXDE+XFCE, aptitude, VLC, GIMP, Calamares and agents on every
  platform; kernel and GRUB selected per architecture
  (amd64 BIOS+UEFI, the rest UEFI/U-Boot), microcode only
  amd64, building a foreign architecture via debootstrap
  --foreign + qemu-user-static, `DRY_RUN=1` prints the plan.
- **Browser per platform:** Brave from the official repo on
  amd64 and arm64; on armhf and riscv64 Chromium from Debian, because
  Brave does not release for those platforms.
- The `docs/INSTALACJA-PLATFORMY.md` instructions (platform matrix,
  build, installation), README updated as the whole
  system to 7.8. Honestly: the ROBIN kernel has no riscv64
  or i386 port (i386 only HOOD BIOS), the armhf/riscv64 images were not
  tested on a physical SBC, Raspberry Pi requires
  the manufacturer's firmware.

## ArmaniOS amd64: LXDE and aptitude (without a ROBIN kernel bump) — 2026-12-20

- **LXDE in the amd64 ISO as the default light desktop** for an old laptop
  (`lxde`, `lxterminal`, `pcmanfm` in `amd64/build-iso.sh`;
  LightDM default session in the overlay
  `etc/lightdm/lightdm.conf.d/50-armanios-lxde.conf`, Calamares
  `displaymanager` set to `startlxde`/`LXDE`). XFCE remains
  installed as an alternative to choose on the login screen.
- **aptitude in the amd64 ISO** alongside apt (Debian's text package
  manager, `aptitude -h` / `man aptitude`); the `agents` account has
  `/usr/bin/aptitude` in limited sudo, so agents can
  manage packages also via aptitude.
- README updated as the whole system (the amd64 release
  section), the `docs/INSTALACJA-AMD64.md` instructions corrected to
  Debian 13 (trixie) and supplemented with LXDE/aptitude. The
  `ArmaniOS_amd64.iso` image rebuilt locally, outside git.

## amd64 release for laptop/VM (Linux, without a ROBIN kernel bump) — 2026-12-20

- **Installable amd64 ISO based on Debian 13 (trixie) x86_64**
  (`amd64/build-iso.sh`, overlay `amd64/overlay/`, instructions
  `docs/INSTALACJA-AMD64.md`): live + Calamares graphical installer
  to the disk of an amd64 laptop or virtual machine,
  XFCE desktop, NetworkManager, PipeWire, firmware
  iwlwifi/realtek/misc-nonfree and Intel/AMD microcode.
- **Real Brave browser** from the official Brave
  repository (Chromium engines, plugins), **VLC** for music/video
  and **GIMP** for photo editing in the GUI.
- **Agents in the main role:** systemd service `armani-agents`
  (agent registry, agent-agent chess self-learning with weights/Elo
  in `/var/lib/armani-agents/`, audit), command
  `armani-agents list|chess|audit|sysinfo`, `agents` account
  with limited sudo (apt-get/systemctl/armani-agents),
  live account `armani`/`armani`.
- Honestly: this is Debian with an ArmaniOS overlay, not the ROBIN kernel on
  real hardware; no Secure Boot signature; amd64 agents
  without built-in LLM models. The `ArmaniOS_amd64.iso` image
  built locally, outside git (`*.iso` in `.gitignore`).

## ROBIN 7.7: system managed by agents, self-learning of every agent and agent-agent chess — 2026-12-20

- **AgentOS (`agentos`, alias `agentctl`, `kernel/agentos.c`,
  hybrid classification, `libagentos` library, getit package
  `agentos` 7.7 — 32 libraries, 261 `/bin` programs,
  275 man pages):** a system oriented toward management by
  agents. Autonomy modes `manual|supervised|agent-managed`
  (default `agent-managed`; change only by human/root),
  eight system goals (health, security, agents, languages,
  libraries, cloud, git, chess) with a task queue
  (`agentos goals|queue|plan`), execution `agentos tick|run [n]`
  through `agent_api_run` — per-agent permissions, SELinux and audit;
  an agent ticks only itself (`programy` permission), reads
  require `odczyt`, lockdown stops the tick. Policy
  (`agentos policy`): human/root keeps a veto over the mode,
  learning reset, management of agents/permissions, SSH
  keys, installation, USB writing, power, destructive
  operations and sending outside.
- **Self-learning algorithms of every agent:** its own profile for
  the eight goals — task selection by UCB/epsilon-greedy bandit
  (untried first, rarity bonus, exploration every
  fifth episode), Q-learning/TD after a +1/−1 reward, success
  EMA and Elo ranking; `agentos learn status|raport|agent <nazwa>|
  train [n]|reward <agent> <cel> ok|fail|reset` (reset only
  human), saving RAM + `/mnt/jrk/agentos-nauka.txt`.
  Self-learning does not change permissions. Library domains
  `armanios.agentos`, `armanios.learn`, `armanios.chess`.
- **Agent-agent chess:** `agentos chess <agent1> <agent2>
  [max]` and `agentos chess turniej|liga` (round-robin of enabled
  agents with read access) on the existing engine: minimax
  alpha-beta, each agent's TD weights after the game, PGN RAM/JRK.
- Tests: `make test-agentos` (26 QEMU commands) in the Makefile and CI;
  gcloud/repo/git versions in tests 7.7, `appclass ensure all`
  29 packages. Honestly: simple deterministic algorithms,
  not a neural network; no background daemon — the queue is executed by
  tick/run/train; one chess game at a time.

## ROBIN 7.6: git and agent access to git/git-repo/gcloud/languages/libraries/all programs — 2026-12-20

- **New `git` program** (`kernel/git.c`, userspace
  classification, getit package `git` 7.6, `libgit` library
  — 31 libraries, 259 `/bin` programs, 273 man pages):
  local repository `/mnt/jrk/.git`
  (HEAD/config/index/log/branches), commands
  `init|status|add <plik>|commit -m <tekst>|log|branch
  [nazwa]|checkout [-b] <gałąź>|config user.name/user.email|
  remote add origin <url>|show|diff|test|version`; the commit
  hash is SHA-256 of the parent, branch, message and index.
  Honestly without the clone/fetch/push protocol, merge/rebase
  and object format compatibility with upstream.
- **New agent permissions** `git`, `gcloud`, `jezyki`,
  `programy` (alongside odczyt/getit/siec/dyski/power/secur/kod/
  biblioteki; managing agents still only human/root):
  git and git-repo writes require `git`, gcloud/gsutil/bq
  writes (auth, config set, SSH keys for OS Login)
  require `gcloud`, executing code in every language
  (Python, Cython, Rust, Kotlin, Ruby, JavaScript, Java,
  Node.js, HTML, crosslib, JS in Brave) requires `jezyki`
  (Python previously fell under read), and program commands
  beyond pure reading and special permissions
  require `programy` — access to all programs.
  `pip install/upgrade` now requires `getit`. Default roles:
  admin and operator have git/gcloud/jezyki/biblioteki/programy,
  observer read and all programs without git/gcloud writes
  and code execution. Lockdown blocks code,
  libraries, languages and git. Every execution by an agent,
  also nested from libraries, passes the permission gate
  and goes into the audit (`agents log`).
- **The `agents access [nazwa]` command** shows the agent
  access matrix (git/git-repo, gcloud, languages, libraries,
  all programs); agent library domains
  `armanios.git` and `armanios.programs`, updated
  permission labels of the gcloud/gitrepo/languages/crosslib domains.
- **Tests:** new scenario `make test-agents-access`
  (33 QEMU commands: git init/add/commit/log/branch/checkout/
  remote, agents access, agent local git/gcloud/rustc/repo/
  libs OK, observer refusals git/gcloud/rustc/python, audit,
  appclass/getit git, `-help`/`man`), added to GitLab CI;
  regressions test-qemu ×3, interrupts, usermode, browser,
  appclass, languages, media, full, security, crosslib,
  gcloud, gui, gitrepo PASS; `check_help.py` and
  `check_full.py` OK (259/259, registry 273, 31 libraries).
  README updated as the whole system to 7.6.

## ROBIN 7.5: git-repo (repo/git-repo) — 2026-12-20

- **git-repo installed in the system** at Armani's
  command: the `repo` and `git-repo` commands in `/bin`
  (258 programs, 272 man pages), each with `-help`/`man`,
  without a desktop icon. Userspace classification (registry
  272 entries: kernel 54, userspace 153, hybrid 65),
  dependencies `libgitrepo libnet libssl libxml libcrypto`,
  getit package `git-repo` 7.5 (`sudo getit install
  git-repo` classifies during installation as userspace;
  `appclass ensure all` now pulls in 27 packages),
  `libgitrepo` library (30 libraries), agent
  domain `armanios.gitrepo` (init/sync/sample/import
  requires the `kod` permission).
- **XML manifest of many repositories** as in Google/Android's
  `repo` tool: `repo init -u <url-manifestu.xml>
  [-b gałąź] [-m plik.xml]` (configuration
  `/mnt/jrk/.repo/config`), `repo sync [projekt] [-jN]`
  downloads manifest.xml via HTTP/HTTPS, parses
  `remote`/`default`/`project`, writes
  `.repo/projects.txt` and project markers in `.repo/`
  (new `fs_jrk_mkdir`), `repo list|forall|status|manifest`
  shows projects with remote addresses and revision,
  `repo manifest import <plik.xml>` imports a manifest
  from JRK, `repo sample` writes an example manifest
  offline, `repo test` is a parser selftest. State in RAM
  and on JRK when mounted.
- Honestly: this is not the full upstream git-repo (Python) —
  ArmaniOS does not yet have the git protocol (clone/fetch/push
  of pack objects), so sync prepares the `.repo`
  structure and the project list, but does not clone repository
  contents; a manifest from a git repository must be given
  as a direct URL of an `.xml` file or imported from JRK.
- New QEMU test `make test-gitrepo` (15 commands, also
  in GitLab CI); test expectations updated to
  7.5/258/272/27 packages. ROBIN kernel version
  7.4 → 7.5 (`kernel/drivers.h`), README updated
  as the whole system to 7.5.

## ROBIN 7.4: agents' SSH keys for Google Cloud OS Login — 2026-12-20

- **Agents' SSH keys loaded to the cloud** at Armani's
  command: `gcloud compute ssh-keys list|status|upload
  [agent|all]` (aliases `gcloud compute os-login ssh-keys
  add [agent|all]`, `gcloud ssh-keys upload`) sends the agents'
  **public** Ed25519 keys to the Google Cloud OS Login
  API (`POST oslogin.googleapis.com/v1/users/<konto>:
  importSshPublicKey?projectId=<projekt>`, HTTPS/TLS 1.3,
  Bearer token from RAM). Account from `gcloud config set account
  <e-mail>`, project from `gcloud config set project <id>`.
- **Security:** private keys (seeds) never
  leave ArmaniOS — the new getter
  `agents_ssh_public_get` returns only the name, the OpenSSH
  public key line, the SHA256 fingerprint, generation
  and enabled state. Without account/project/token, upload
  prepares the keys and reports the lack outright (it does not pretend
  to send); the state of a successful send (name/fingerprint/project/
  account, without keys and token) on JRK
  `/mnt/jrk/gcloud-ssh.cfg`, `security_event` audit,
  agent upload requires the `security` permission.
- Updated `-help`/`man gcloud`, `libgcloud`,
  agent domain `armanios.gcloud`, getit package
  `google-cloud-cli` 7.4, `gcloud version` version from
  `KERNEL_VERSION`; the gcloud selftest also checks the OS Login
  payload, URL encoding of the account and the presence of agents'
  keys. The `make test-gcloud` scenario extended
  with the key list, upload without an account and the OS Login alias
  without a token.
- ROBIN kernel version 7.3 → 7.4 (`kernel/drivers.h`),
  README updated as the whole system to 7.4.

## ROBIN 7.3: yellow/green GUI, dropdown menus and buttons — 2026-12-20

- **Yellow/green window theme** in all applications
  with an interface: yellow window backgrounds and selection fields, green title
  bars, frames, taskbar and start menu, and green-yellow
  buttons. One `GUI_YELLOW*`/`GUI_GREEN*` palette in
  `kernel/desktop.c` covers general and special windows (Brave,
  Atom, Dyski, Programy, Szachy, GIMP, VLC, GOM, Rufus,
  Agenci), the terminal and resource monitor; the text serial/ARM/ARM64
  desktop has a yellow-green ANSI header.
- **Dropdown selection-field menu** at the bottom of every application
  window: clicking the field opens a menu with options and checkboxes,
  clicking an option selects the value and executes a real program
  command. The geometry of the field, menu and buttons is shared
  for drawing and PS/2 mouse clicks, also in small windows.
- **Clickable `+`, `-` and new `Wykonaj` buttons**:
  `+`/`-` as before add/remove or enable/disable
  depending on the program, and `Wykonaj` applies the selected value
  from the dropdown menu. Equivalent commands:
  `gui dropdown|choose <wartosc>|plus|minus|action|status|theme`,
  `<aplikacja> gui ...` and `gui <aplikacja> ...` (aliases
  `button|apply|wykonaj`, `theme|motyw`); updated
  `-help`/`man gui` (256 programs, 270 man pages).
- New QEMU test `make test-gui` (13 commands: theme, status
  of Brave/Sieci/Programów, dropdown and choose of Brave and Sieci,
  the `Wykonaj` button via `gui action`, the Agenci panel,
  `-help`/`man`), added to GitLab CI. Screenshot
  `docs/gui-zolty-zielony.png` (Brave with an open dropdown
  menu and `+ Karta`/`- Karta`/`Wykonaj` buttons) from QEMU
  x86_64, verified visually.
- ROBIN kernel version 7.2 → 7.3 (`kernel/drivers.h`),
  README updated as the whole system to 7.3.

## ROBIN 7.2: Google Cloud CLI (gcloud/gsutil/bq) — 2026-12-20

- **Google Cloud CLI installed in the system** at Armani's
  command: the `gcloud`, `gsutil` and `bq` commands in `/bin`
  (256 programs, 270 man pages), **userspace** classification
  (registry 270 entries), getit package **`google-cloud-cli`**
  7.2 (classification during installation, `appclass deps gcloud`
  shows `libgcloud libnet libssl libjson libcrypto`
  and `getit:google-cloud-cli`; `appclass ensure all` now pulls in
  26 packages), `libgcloud` library (29 libraries),
  agent domain `armanios.gcloud` (auth/config set requires
  the `security` permission), `-help`/`man` for all three
  commands, without a desktop icon.
- **Commands:** `gcloud version|info|status|test`,
  `gcloud config list|set project|account|compute/region|
  compute/zone|get-value|unset` (configuration on JRK
  `/mnt/jrk/gcloud.cfg`, default `europe-central2`),
  `gcloud auth list|login|set-access-token <token>|
  print-access-token|revoke`, `gcloud projects list|describe`,
  `gcloud compute instances list`, `gcloud storage ls`,
  `gcloud iam service-accounts list`, `gcloud services list`,
  `gcloud components list`, `gsutil ls`, `bq ls`.
- **Real Google API:** list calls go via HTTPS
  (TLS 1.3, CA store) with the `Authorization: Bearer` header
  (new `netstack_https_get_auth`/`tls_https_get_auth`);
  the OAuth2 token is provided by the user, lives only in RAM, is
  masked and never goes to disk or the audit.
  Honestly: without interactive OAuth in the browser
  and the full upstream SDK; missing token/QEMU sandbox reported
  outright.
- **Tests:** new `make test-gcloud` (also in GitLab CI),
  `test-full` counters updated (270/256/256, ensure 26).
- **README** updated as the whole system to 7.2.

## ROBIN 7.1: GitLab pipeline — boot-memory as an allow_failure job — 2026-12-20

- **Symptom:** the GitLab pipeline still failed on
  `make test-boot-memory`: `FAIL: boot-memory BIOS: timeout:
  brak promptu armash po boocie (transkrypt seriala: 0 B, kod
  wyjscia QEMU: None)`. HOOD Stage1 writes to serial right after
  the MBR starts, so 0 B means that on the runner QEMU does not boot
  the disk image via BIOS at all — even though the `-kernel`
  tests (test-qemu, test-interrupts) pass, and locally
  boot-memory passes for BIOS and UEFI.
- **CI:** `boot-memory` split out of the main `build` job into
  a separate `allow_failure: true` job (shared `.default`
  with package installation via `extends`). The job still
  runs and reports its result, but does not block the pipeline;
  the main job runs check_help, check_full and all
  the remaining QEMU tests. Locally `make test-boot-memory`
  remains a hard test.
- **boot-memory test:** after a timeout booting the disk image via
  BIOS it also tries the ISO via CD-ROM (El Torito hard-disk
  emu, a different SeaBIOS path than ide-hd), and the SeaBIOS
  firmware log from debugcon (port 0x402) lands in
  `build/boot-memory-*-debug.log` and on failure is
  printed in the job log, instead of empty 0 B.
- **README** updated as the whole system (CI section:
  two jobs, the reason for allow_failure, the ISO fallback and debugcon).

## ROBIN 7.1: GitLab pipeline fix (clang auto-var-init flag) — 2026-12-20

- **Symptom:** the GitLab pipeline failed building the x86_64
  kernel: `clang: error: '-ftrivial-auto-var-init=zero' hasn't
  been enabled; enable it at your own peril ... with
  '-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang'`
  (repeated for every file, `make: *** [Makefile:33:
  build/kernel-x86_64.elf] Error 1`). The local newer clang
  accepts the flag alone, the older clang from Debian bookworm
  (the CI image) requires the additional enabling flag.
- **Conditional flag in the Makefile:** `AUTO_VAR_INIT` is
  detected by a probe on every make run — the probe
  compiles a test file with just the flag
  `-ftrivial-auto-var-init=zero`; when the compiler rejects it,
  it tries with
  `-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`
  appended (the older Debian clang); when that also fails,
  the flag is skipped (a compiler without support). Zeroing
  automatic variables stays enabled everywhere
  the compiler supports it, and the build does not fail on any
  clang/gcc version.
- **README** updated as the whole system (CI section
  and compiler hardening: conditional enabling of the flag).
- **Verification like the runner:** the probe checked for the new
  clang, gcc, a simulated old Debian clang
  (rejects the flag alone as in the CI log, accepts it with the
  enabling flag) and a compiler without support; a clean copy of the repo
  without `private/` and `build/` with the simulated old clang
  and the full test sequence from `.gitlab-ci.yml` — the result
  in the commit report; the pipeline after Armani's push is to
  confirm the same on GitLab.

## ROBIN 7.1: GitLab pipeline fix (boot-memory BIOS) — 2026-12-20

- **Symptom:** the GitLab pipeline failed on `make test-boot-memory`:
  `FAIL: boot-memory BIOS: timeout: brak promptu armash po
  boocie` (the ISO image built correctly, kernel 3922 sectors),
  even though locally the same test passed for BIOS and UEFI.
  The runner runs in QEMU TCG without KVM and is much slower,
  and booting the live image additionally has a 5-second HOOD menu.
- **Test resilient to a slow runner**
  (`tools/test_kernel_features.py`): boot-memory BIOS sends
  Enter every 3 s to bypass the HOOD menu and the dependency on BIOS
  ticks; the disk image boots as `snapshot=on` (without a file
  lock or mutating the image) with `-boot order=c,menu=off`; a boot
  timeout retries once on a fresh QEMU, and FAIL reports the
  serial transcript size and the QEMU exit code instead of
  empty "last serial lines".
- **Timeouts:** `BOOT_TIMEOUT ?= 180` in the Makefile for
  `test-boot-memory`; CI calls make with `QEMU_TIMEOUT=120
  FEATURE_TIMEOUT=180 BOOT_TIMEOUT=180`.
- **HOODKSEC marker:** the kernel sector count in stage2 is
  patched after a unique 8-byte `HOODKSEC` marker
  (previously the last occurrence of `HOOD`, which also occurs
  as an immediate in `fill_bootinfo` — with a different linker
  layout the patch could hit code and stage2 would load the default
  64 sectors); `tools/make_images.py` requires exactly one
  marker and verifies the written patch. The img+iso images are built by
  one recipe (grouped target `&:`).
- **Verification like the runner:** a clean copy of the repo without `private/`
  and `build/`, `check_help` + `check_full` and the full test
  sequence from `.gitlab-ci.yml` locally — the result in the commit
  report; the pipeline after Armani's push is to confirm the same
  on GitLab.

## ROBIN 7.1: all hardening built into the kernel and cross-language libraries — 2026-12-20

- **All hardening built into the kernel**
  (`kernel/security.c`, `libsecurity`, commands
  `security status|test|integrity|mitigations|random|log`):
  compiler with stack canary (guard randomized at startup
  in boot asm: TSC x86_64, ARM/ARM64 timer), zeroing
  automatic variables, `-fno-delete-null-pointer-checks`,
  `-fwrapv`, format-security; x86_64 **retpoline + CET
  endbr64** (kernel and ring 3 runtime), ARM64
  **branch-protection PAC/BTI**.
- **x86_64 memory and process:** unified kernel page tables
  **W^X/NX** (code RO+X, rodata RO+NX, data/stack/MMIO RW+NX,
  supervisor, `usermode_wx_verify` verification; removed
  duplicated security tables, which a ring 3 process lost after
  returning), `CR0.WP`, SMEP/SMAP/**UMIP**; ring 3 process:
  separate PML4, **guard page** under the stack, **stack ASLR**,
  **syscall filter** (allowlist read/write/exit, call/byte
  limits, denial audit and counters), ELF without RWX,
  `PT_INTERP` and executable `PT_GNU_STACK`, entry only
  in an X segment, **zeroing process pages** on release.
- **CPU mitigations and CSPRNG:** **IBRS/STIBP/SSBD** via
  `IA32_SPEC_CTRL` and **IBPB** for a ring 3 process, when the CPU
  reports them (`security mitigations`; the default QEMU qemu64
  does not have them and the status says so plainly); **kernel CSPRNG**
  SHA-256 DRBG (ratchet+reseed, entropy RDRAND/RDSEED/TSC
  or ARM/ARM64 timer + RTC) used by `security random`,
  crosslib `random_hex`, SSH and agent key seeds.
  **Image integrity:** SHA-256 of `.text+.rodata` from startup
  verified in constant time (`security integrity`);
  primitives `security_consttime_eq`/`security_secure_zero`.
  Honestly: no KASLR, CET shadow stack only with CPU
  support, no ARM/ARM64 MMU W^X.
- **Cross-language libraries** (`kernel/crosslib.c`,
  `libcross`, programs `crosslib`/`xlib` with `-help`/`man`,
  userspace classification, dependencies in `appclass deps`):
  one ABI `sha256/md5/sha1/base64_encode/base64_decode/
  crc32/json_get/json_valid/xml_text/kv_set/kv_get/sqrt1000/
  random_hex/version/upper` for **C** (`crosslib_call`),
  **Python** (`armanios.sha256`, `armanios.crosslib`),
  **Rust** (`armanios::sha256`), **Kotlin/Ruby/Java**
  (`ArmaniOS.sha256`), **JavaScript** (`armanios.sha256`),
  **Node.js** (`require("armanios").sha256`) and **HTML**
  (`{{crosslib:sha256:abc}}` in Brave). Commands
  `crosslib list|langs|show|call|bindings <jezyk>|test`;
  samples of each language print `sha256=ba7816bf...` from the ABI;
  agent domain `armanios.crosslib` (call/test: `kod`
  permission). The FFI bridge resolves literals at transpile time
  of userspace languages (logic still in ring 3); without dynamic
  `.so` linking and full upstream runtimes.
- **Registries and tests:** 253 `/bin` programs, 267 man pages,
  classification registry 267 (kernel 54, userspace 148,
  hybrid 65), 28 libraries; new `make test-security`
  and `make test-crosslib` in QEMU and in GitLab CI.
  README rewritten as a whole to 7.1.

## ROBIN 7.0.0 release: README from scratch and a clean ISO — 2026-12-20

- **New v7.0.0 release** replaces the previous public
  v6.5.0 release (the previous release to be deleted after creating
  the new one). It covers stages 6.6–7.0: memory map, page
  allocator, exception IDT, ring 3, `int 0x80` syscall and ELF64
  loader (6.6), HTML/CSS/JavaScript browser engine
  in the ring 3 userspace runtime connected to Brave (6.7),
  kernel/userspace/hybrid application classification with an application
  runtime, classification during installation and the languages
  Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML (6.8),
  the full registry of 75 VLC/GOM codecs and M3U playlists (6.9)
  and full functionality of all classified
  programs, DEFLATE/inflate, PNG/GIF/BMP decoders,
  WAV PCM/G.711 via AC97, tar/tar.gz/zip archives
  and HTTP/HTTPS gzip (7.0).
- **Clean ISO without the private voice:**
  `ArmaniOS_ROBIN_v7.0.0.iso` built solely from code
  from the repository after temporarily moving aside
  `private/startup_voice.h` (the asset restored locally
  after the build, still outside git); the SHA256 sum in the file
  `ArmaniOS_ROBIN_v7.0.0.iso.sha256` and the release notes
  `release-notes-v7.0.0.md`. The ISO boots via BIOS
  (El Torito) and UEFI; boot verified in QEMU.
- **README rewritten as a whole** of the system for the
  7.0.0 release (release section, rules, architectures, HOOD/voice/
  owl, ring 3/ELF userspace, browser engine,
  classification and languages, desktop/GUI/Brave/Disk Director,
  armash, JRK/ChaCha20, getit/apt, AI agents with SSH keys,
  network/HTTPS/Tor, SELinux, hardware/AMD64, installer/Rufus,
  multimedia and honest gaps).

## ROBIN 7.0: full functionality of classified programs — 2026-12-20

- **Complete classification 251/251:** the `appclass` registry
  covers all `/bin` programs (kernel 51, userspace 133,
  hybrid 65, userspace 146 with zip/unzip; in 6.8 only 127/249 were classified) and
  getit package commands and aliases (`Muse`, `hello-win`,
  `users`, `claude`) — 265 entries in total, without duplicates.
  Missing kernel/hybrid programs no longer come out as
  default userspace and cannot be run via
  `appclass run` against their class.
- **Dependencies of every program:** system libraries
  from the `libs` registry (26) and required getit/pip packages
  (`deps_libs()`/`deps_pkgs()` in `kernel/appclass.c`), e.g.
  Brave `libbrowser/libnet/libssl` + `getit:html5`,
  `pip:html5lib/dukpy/beautifulsoup4`; VLC/GOM
  `libavcodec/libavformat/libaudio`; languages packages
  `rust/kotlin/ruby/nodejs/openjdk/html5`; Python all
  pip modules; GIMP `pillow/matplotlib`; games `pygame`.
- **Commands:** `appclass deps <app>`, `appclass full [app]`
  (audit: class, `/bin`, `-help`/`man` 265 pages, libraries,
  packages, runtime), `appclass ensure <app|all> [online]`
  (pulls in missing getit/pip packages via
  `getit_ensure_package()`/`pip_ensure_package()`;
  `online` first downloads APT indexes `getit update`
  HTTP/HTTPS; an agent requires the `getit` permission, audit),
  `appclass verify` (audit of the whole + application runtime).
  AMD firmware deliberately outside `ensure` (downloading/loading
  unavailable, detection `amd-info`/`amd-gpu`); the system still does not download
  `.deb` contents from a remote repo.
- **Host check and tests:** new `tools/check_full.py`
  (every `/bin`, getit command and help entry classified,
  dependency tokens exist in the registries) in GitLab CI;
  new `make test-full` in QEMU x86_64 (full 265/251/251,
  Brave deps, full VLC, `sudo appclass ensure all` 25 packages,
  verify, Rust sample, requests import after ensure, help/man).
  README rewritten as a whole to 7.0.

## ROBIN 6.9: VLC/GOM codecs, playlists and the Brave homepage — 2026-12-20

- **All video codecs in VLC (29)** and **all audio
  codecs in GOM Audio (35)** in the `codecs` registry (75 in total
  with 11 image codecs): H.261, MPEG-1/2/4, H.264, H.265,
  H.266/VVC, VP8/VP9, AV1, Theora, VC-1, RealVideo, MJPEG,
  ProRes, DNxHD, CineForm, FFV1, Dirac, Hap, Lagarith,
  HuffYUV, FLV1, VP6, SVQ3, Indeo, Cinepak, AVS2, LCEVC and
  AAC/HE-AAC/ALAC, MP1/MP2/MP3, FLAC, Vorbis, Opus, AC-3,
  E-AC-3, DTS/DTS-HD, TrueHD, PCM/ADPCM, WMA, AMR-NB/WB, GSM,
  Speex, APE, WavPack, TTA, DSD, ATRAC, RealAudio, Musepack,
  Shorten, QCELP, EVRC, iLBC, G.711/G.722/G.726. Aliases
  (avc/hevc/vvc/divx/xvid/wmv/aac+/dd/dd+ etc.), recognition
  by header and extension, `vlc codecs`, `gom codecs`,
  `codecs show <kodek>`, counters in `codecs list/test`.
  Honestly: MP3/H.264 parsers, PPM/BMP full, the rest status
  `rejestr` = no sample/pixel decoder.
- **VLC and GOM Audio playlists:** up to 32 items,
  `playlist list|add <plik>|remove <nr>|clear|shuffle on|off|
  repeat off|one|all|save [plik.m3u]|load [plik.m3u]`
  (M3U on JRK), repeat/shuffle in the timeline and `next`, status
  and GUI show repeat/shuffle and list size; sample
  playlists of 5 items each. `-help`/`man` updated
  (249 programs, 261 man pages).
- **Brave homepage:** `brave home` to
  `https://pl.xhamster.com` in QEMU x86_64, screenshot
  `docs/brave-homepage.png` (1024×768). In the sandbox DNS
  returns 198.18.x.x and direct TCP/TLS does not go out,
  so the page did not load content (`HTTP 0`, no content
  in the screenshot) — reported honestly, without pretending.
- **Tests:** new `make test-media` (QEMU x86_64, 18 commands:
  registry 29/35/11, VLC/GOM codecs, playlists add/repeat/
  shuffle/save M3U/clear/load/remove, help/man) added
  to GitLab CI; README rewritten as a whole to 6.9.

## ROBIN 6.8: application classification and userspace languages — 2026-12-20

- **Kernel/userspace/hybrid classification** (`appclass`,
  alias `klasyfikacja`, `kernel/appclass.c`): an application registry
  with class and reason. Kernel: hardware, drivers, FS, stack,
  security, privileged services. Userspace: applications,
  games, editors, multimedia, clients, tools and language
  runtimes. Hybrid: GUI with privileged operations
  (Brave, Dyski, installer, Rufus, agents, getit).
  `appclass list|kernel|userspace|hybryda|show|run|test`;
  the kernel class cannot be run as an application.
- **Ring 3 application runtime like the browser:**
  `user/app_runtime.c` + `kernel/app_engine.c` — a static
  ELF64 embedded in the x86_64 kernel, read/write/exit syscalls,
  application logic (Snake, chess, codecs, GIMP/VLC/GOM,
  editors, files, AI/Proton/Remmina/PuTTY clients, Programy,
  clock) outside the kernel; ARM/ARM64 an explicit kernel fallback.
  The compositor/framebuffer and services stay in the kernel.
- **Classification during installation:** getit, `.deb`, `.exe`,
  pip and the system installer summary classify a program
  right away (driver/firmware/kernel = kernel service with sudo
  and audit, daemon = hybrid, application/module = userspace),
  print the class and reason, manifest `/mnt/jrk/appclass.txt`.
- **Languages Rust, Kotlin, Ruby, JavaScript, Java, Node.js
  and HTML** (`languages`/`jezyki`, `kernel/languages.c`):
  commands `rustc`, `cargo`, `kotlin`, `kotlinc`, `ruby`,
  `javascript`, `js`, `node`, `nodejs`, `java`, `javac`,
  `html` with `--version|status|sample|test|-e|plik JRK`,
  `-help`/`man` (249 `/bin` programs, 261 man pages).
  Subsets executed by the Brave JS engine in ring 3, HTML
  rendered in Brave; syntax in Atom/nano/msedit; getit packages
  `rust/kotlin/ruby/nodejs/openjdk/html5`, pip
  `html5lib`/`dukpy`; libraries `libappclass`/`liblanguages`,
  agent domains `appclass`/`languages` (execution: `kod`).
  Honestly: without full rustc/JVM/CRuby/V8 and downloading
  crate/gem/npm/Maven.
- **Tests:** `make test-appclass` and `make test-languages`
  (QEMU x86_64) added to GitLab CI; README rewritten
  as a whole to 6.8.

## ROBIN 6.7: HTML/CSS/JavaScript browser engine — 2026-12-20

Continuation of the plan after ROBIN 6.6: browser userspace runtime,
HTML/CSS/JavaScript engines, Brave connected to the engine
and browser functionality tests.

- **Ring 3 userspace runtime:** `user/browser_runtime.c` +
  `user/browser.ld` — a static ELF64 ET_EXEC at `0x40000000`
  (W^X: text R+X, data/bss RW+NX), built by the Makefile into
  `build/browser_runtime.elf` and embedded in the x86_64 kernel as
  `build/browser_runtime.h`. Process I/O channel: new syscall
  `read=0` (kernel input buffer, mapping
  and page writability validation, SMAP-aware copying), `write=1`
  captured into a kernel buffer (`usermode_run_elf_io`),
  process stack enlarged to 64 KiB (JS parser recursion).
  ARM/ARM64: the same engine in the kernel as an explicit fallback;
  a ring 3 runtime error switches rendering to the fallback
  with a message and audit.
- **HTML/CSS/JS engine** (`kernel/browser_engine.c/.h`, pure
  freestanding C without libc, the same code in ring 3 and in the kernel):
  the HTML parser builds a DOM (256 nodes, attributes
  id/class/href/src/style/onclick/value/type, entities, void tags,
  raw script/style/title); CSS with a selector cascade
  tag/.class/#id/descendant, specificity, inline styles,
  colors (named/#rgb/#rrggbb/rgb()), background, bold,
  italic, underline, alignment, display:none and font
  size; a JavaScript interpreter (variables, functions, if/while/for,
  operators, strings and template literals, console/alert,
  document.getElementById/querySelector, mutations
  textContent/innerHTML/className/style/title, classList,
  setAttribute, createElement/appendChild, onclick/
  addEventListener, setTimeout immediate, localStorage in RAM);
  block layout with wrapping, headings, lists, tables, links,
  buttons, forms, images as alt placeholders. Render
  protocol: @title/@meta/@console/@link/@button + styled lines.
  Honestly: without JIT/modules/fetch/canvas/images/video; external
  scripts counted, not downloaded.
- **Brave connected to the engine** (`kernel/browser.c/.h`,
  `kernel/fs.c`, `kernel/desktop.c`): HTTP/HTTPS/Tor pages,
  `file:///mnt/jrk/<plik.html>` and the new `brave://engine-test`
  rendered to a DOM instead of the raw page body; the GUI window
  draws lines with CSS colors, bold, alignment
  and heading sizes (screenshot `docs/brave-engine.png`).
  Commands `brave engine status|test`, `brave dom`, `brave links`,
  `brave click <n>` (relative addresses resolved),
  `brave button <n>` (onclick), `brave console`, `brave js <kod>`
  and terminal `browser`/`silnik
  status|test|render|dom|links|buttons|console` (without a desktop
  icon). Tabs/history/bookmarks/downloads/Shields/Rewards/
  VPN/private mode/search/zoom/homepage unchanged.
- **Registries and permissions:** programs `browser` and `silnik`
  in `/bin` with `-help`/`man` (233 programs, 245 man pages,
  `tools/check_help.py` OK), library `libbrowser` (24
  in the `libs` registry), agent domain `armanios.browser`.
  Agent gate: navigation and `brave click` require `siec`,
  `browser test|render` and `brave js|button|engine test`
  require `kod` (lockdown blocks); audit like other commands.
- **Tests:** new `make test-browser`
  (`tools/test_kernel_features.py browser`, added to GitLab
  CI): ring 3 mode, engine selftest (DOM/CSS/JS/console/
  links/buttons/onclick/extra JS), `brave://engine-test`,
  dom/links/button/console/js/click, `-help`/`man`, syscall ABI
  regression. Build x86_64/ARM/ARM64 without warnings;
  `make test-qemu`, `test-interrupts`, `test-usermode`
  and `test-browser` PASS in QEMU. README rewritten from scratch
  as the whole system (ROBIN 6.7).

## ROBIN 6.6: memory map, IDT, ring 3 and ELF userspace — 2026-12-19

Applied changes from Armani's screenshots (userspace preparation
stages), based on ROBIN 6.5 and CI commit `89218bc`:

- **x86_64 memory map and page allocator:** HOOD v2 bootinfo
  (`kernel/bootinfo.h`) carries up to 64 physical memory regions.
  HOOD BIOS fills them from INT 15h E820, HOOD UEFI from GetMemoryMap
  (descriptor conversion: Conventional/BootServices = usable,
  ACPI reclaim/NVS, the rest reserved), and with QEMU `-kernel`
  the kernel parses the Multiboot mmap (fallback `mem_upper`, and without a map
  an explicit 128 MiB assumption). A bitmap 4 KiB page allocator
  below 4 GiB zeroes allocated pages and frees them; the first
  MiB, the kernel with BSS and bootinfo are reserved. The kernel builds
  its own page tables (identity 4 GiB, 2 MiB supervisor pages)
  and checks kernel address translation at boot. Reports:
  `usermode memory`, `hood` (region count), `/proc/meminfo`
  (`MemTotal`/`MemFree` from the allocator).
- **Exception IDT:** x86_64 IDT for CPU exceptions 0–31 (stubs
  with an error code or dummy, the handler prints vector/error/RIP,
  for #14 also CR2; a kernel exception stops the CPU). Legacy PIC
  remapped to vectors 32–47 and masked (timer IRQ0 no longer
  hits vector 8 double fault), IRQ stubs do EOI;
  input still by polling, PIT ~100 Hz.
- **Ring 3 and syscall ABI:** GDT with user code/data
  DPL3 descriptors and TSS with the kernel stack, entry to ring 3 via `iretq`
  (CS=0x1b, SS=0x23), `int 0x80` DPL3 gate: `write=1`
  (fd 1/2, range/mapping validation, SMAP-aware copying
  `stac`/`clac`) and `exit=60`, other numbers `-ENOSYS`. NXE and
  SMEP/SMAP enabled when the CPU reports them.
- **ELF userspace and recovery after a process fault:** a loader
  of static ELF64 `ET_EXEC` x86_64 (`kernel/usermode.c`,
  commands `usermode`/`elf status|memory|test|run [plik.elf]|fault`,
  `-help`/`man`, agent only with the `kod` permission, audit):
  `PT_LOAD` segments mapped into a separate process address
  space (its own PML4/PDPT/PD/PT, user pages, W^X/NX per
  flags, an RWX segment rejected, RW/NX stack), synchronous
  load/run/destroy. An exception from ring 3 ends the process and returns to
  the kernel instead of stopping the system. Limitations: one process
  at a time, no scheduler, VFS loader, PIE/dynamic linking
  or full syscall ABI; applications and the browser still in the kernel.
  ARM/ARM64 report the lack of ring 3/ELF plainly.
- **Makefile:** `X86_64_CFLAGS ?=` and
  `X86_64_PROBE_DEP := $(if $(findstring USERMODE_SELFTEST,$(X86_64_CFLAGS)),$(BUILD)/usermode_probe.h)`;
  `tools/make_usermode_probe.py` generates a probe ELF (write/exit=42
  and UD2), and a build with `-DUSERMODE_SELFTEST` runs the test at
  boot. `kernel/usermode.c` built on three architectures,
  `arch/x86_64/usermode.S` only x86_64.
- **Tests:** `tools/test_kernel_features.py` updated to
  6.6 (interrupts: ring 3 process UD2 and the shell after it;
  boot-memory: E820/UEFI map, MemTotal/MemFree, `usermode
  memory`; usermode: status/memory/test ELF + accounts/sudo,
  SELinux, observer via `sudo agents exec` with a password);
  fixed regex assertions (`/proc/uptime` CR, `uid=1000(armani)`).
  Locally: clean `make` x86_64/ARM/ARM64 without warnings,
  `check_help.py` OK (231 `/bin` programs, 243 man pages),
  `make test-qemu` PASS ×3, `make test-interrupts` PASS,
  `make test-usermode` PASS (probe write/exit=42, UD2 #6,
  kernel keeps working), `make images` +
  `make test-boot-memory` PASS (BIOS E820 and UEFI GetMemoryMap),
  `USERMODE_SELFTEST` build PASS at boot. GitLab CI without
  command changes: the same targets will be verified by the pipeline after the push.
- **README** rewritten as a whole to ROBIN 6.6 (userspace
  section: map/allocator/IDT/ring 3/ELF/syscall, honest
  limitations instead of the former gaps IDT/ring 3/memory map).

## CI: mtools/xorriso/ovmf and kernel feature tests — 2026-12-19 (without a version bump, ROBIN 6.5)

- **`.gitlab-ci.yml` per Armani's change:** installation of
  `clang lld llvm make python3 gcc libc6-dev qemu-system-x86
  qemu-system-arm mtools xorriso ovmf`, and the script after `check_help`
  runs one command
  `make test-qemu test-interrupts test-boot-memory test-usermode`
  (previously separately `make` and `make test-qemu`).
- **New Makefile targets** `test-interrupts`, `test-boot-memory`
  and `test-usermode` (script `tools/test_kernel_features.py`,
  QEMU x86_64, serial, commands after the armash prompt, assertions
  per command):
  - `test-interrupts` — TSC/PIT counter (`uptime`,
    `/proc/uptime`) and DOS layer INT 21h handling (`win32 list`).
    The kernel does not yet have an IDT or hardware IRQs (input
    by polling), so the test does not pretend to be an IRQ test.
  - `test-boot-memory` — end-to-end live image boot via HOOD
    BIOS (MBR) and HOOD UEFI (OVMF, VARS copy in temp), bootinfo
    report (`hood`) and kernel memory (`/proc/meminfo`,
    `/proc/version`); depends on `make images` (mtools, xorriso).
    The bootloader does not yet pass the E820/UEFI memory map.
  - `test-usermode` — uid/gid accounts and sudo, SELinux context
    and Enforcing mode, an observer agent performs a read, and
    package installation is denied to it. The kernel does not yet have
    ring 3; isolation is accounts, SELinux and agent permissions.
- `tools/test_kernel_features.py --selftest` checks the assertion
  logic on synthetic responses without QEMU.
- **README** updated as the whole system: test targets,
  CI packages and the pipeline command, repo structure and honest
  gaps (IDT/IRQ, ring 3, E820/UEFI memory map).
- Local tests: clean `make` x86_64/ARM/ARM64 without warnings,
  `check_help.py` OK (229 programs, 241 man), `--selftest` PASS.
  This environment has no QEMU/mtools/xorriso/OVMF, so the QEMU
  run of the new targets will be verified by the GitLab pipeline after the push.

## ROBIN 6.5.0 release: README from scratch and a clean ISO — 2026-12-19 (without a version bump, ROBIN 6.5)

- **README rewritten from scratch as a summary of the system as
  a whole** (project rule): 6.5 release, rules, architectures
  and building, HOOD/logo/voice/owl, desktop and GUI with dropdowns
  and `+`/`-` buttons, Brave, Disk Director, armash, JRK
  and ChaCha20 encryption, getit/apt with network sources, pip,
  Cython, AI agents with Ed25519 SSH keys, network/HTTPS/IPv6/Tor,
  SELinux MAC targeted, hardware/AMD64/USB/Wi-Fi, installer, Rufus,
  settings, multimedia, repo structure and an honest list of gaps.
- **Clean public ISO without the private voice:** build performed
  after temporarily moving aside `private/startup_voice.h`, solely
  from code from the repo. File `ArmaniOS_ROBIN_v6.5.0.iso`
  (12 961 792 B), SHA256
  `ac07c6af52412474895ba27bf849c0693944a3eb74ca8975535758cde32b8910`.
  The ISO boots via HOOD BIOS (El Torito) and UEFI; release notes
  prepared together with the `.sha256` file. Local images
  with the private voice are still not suitable as a release asset.
- Release tests: clean `make` x86_64/ARM/ARM64 without warnings,
  `tools/check_help.py` OK (229 `/bin` programs, 241 man pages,
  32 icons = 32 `.desktop`), `make images`, `make test-qemu`
  PASS on three architectures, boot of the clean ISO in QEMU via
  HOOD BIOS to the ROBIN 6.5 kernel.

## ROBIN 6.5: owl voice at system shutdown — 2026-12-19

- **Owl at shutdown:** before `halt`, `shutdown` (a new command
  shutting down like `halt`) and `reboot` the kernel plays a synthesized
  "hu-hu" hoot — two tones 392 and 349 Hz with an attack/release
  envelope and a light second harmonic, 0.9 s, 48 kHz stereo
  via AC97 DMA (the same BDL as the startup voice; playing
  one stops the other) — and waits for the DMA to end
  (3 s timeout) before stopping the CPU or resetting the machine.
  The serial log shows the hooting and its end before
  stopping.
- **Command `shutdown-sound on|off|play|stop|status`** (without a desktop
  icon; 229 `/bin` programs, 241 man pages): enabled by
  default, `play`/`on` hoot in the background (poll from the main loop,
  `stop` interrupts), `sound mute` and volume 0 mute it.
  The setting persistent on JRK after installation (`shutdown_sound`
  in `system.cfg`, like `startup_sound`).
- **Gates:** `shutdown-sound` like `startup-sound` (also an agent
  with the read permission); `halt`/`shutdown`/`reboot` still
  sudo/root, an agent only with the `power` permission, SELinux
  `kernel_t` as before. New `/bin` entries, `-help`/`man` for
  `shutdown-sound` and `shutdown`, updated `halt`/`reboot`.
- Honestly: on ARM/ARM64 there is no AC97 — the command works, but
  reports no device and nothing plays; the hooting is
  kernel synthesis, not a recording. Kernel version ROBIN
  6.4 → 6.5, README rewritten as a whole.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings,
  `check_help.py` OK (229/241), `make test-qemu` PASS on three
  architectures; QEMU x86_64 with AC97 (audiodev WAV):
  `shutdown-sound status/play/off/on/stop`, `-help`/`man`
  `shutdown-sound` and `shutdown`, mute blocks `play`, writing
  `shutdown_sound=0/1` in `system.cfg` on JRK and `persist load`,
  `halt` without sudo rejected, `sudo halt`/`sudo reboot` hooted
  before stopping/resetting (WAV: 392 Hz, pause, 349 Hz),
  observer agent denied for `shutdown` (no `power`),
  administrator agent shut the system down with hooting; ARM
  and ARM64 regression: ROBIN 6.5 boot, command works, honest message
  about no AC97 on `play` and `sudo shutdown`.

## ROBIN 6.4 — SELinux MAC targeted (userspace 3.12)

- Added a native SELinux engine compatible with the interface of the latest
  SELinux userspace 3.12: targeted policy, contexts
  `user:role:type:level` of people (`unconfined_t`, `sysadm_t`,
  `kernel_t`), AI agents (`agent_t`, `agent_admin_t`,
  `agent_observer_t` by role), processes (`ps -Z`) and files
  (`ls -Z`, `file_contexts`, `matchpathcon`).
- Modes Enforcing (default), Permissive (AVC without blocking)
  and Disabled; commands `selinux`, `sestatus`, `getenforce`,
  `setenforce`, `chcon`, `restorecon`, `getsebool`, `setsebool`,
  `semanage`, `ausearch`, `matchpathcon`, `id -Z` — each
  with `-help` and man (227 `/bin` programs, 239 man pages).
- MAC gate on commands and JRK files: `secret_t`,
  `system_cfg_t`, `agent_cfg_t`, `shadow_t` and SSH keys
  inaccessible to `unconfined_t` and agents; observer only
  read without network; policy change only human/root;
  lockdown blocks weakening. Denials in the AVC audit
  (`ausearch -m AVC`, also `security log`).
- Policy booleans (`agent_network`, `agent_code`,
  `agent_disks`, `agent_getit`, `agent_observer_network`,
  `unconfined_read_secret`, `brave_network`); mode, booleans
  and `chcon` labels persistent on JRK in `system.cfg`.
- Virtual files `/etc/selinux/config`,
  `file_contexts`, `/sys/fs/selinux/enforce|policyvers|mls`;
  library `libselinux 3.12` (23 libraries), agent
  domain `selinux` (24 domains), status in `security status`
  and the Bezpieczeństwo GUI. Without a desktop icon (terminal tools).
- Honestly: a native ArmaniOS engine, not a Linux/libselinux port
  or a binary `.pp` policy; JRK without xattr, labels
  in the kernel registry + `system.cfg`; `setenforce` also writes
  the config. QEMU x86_64/ARM/ARM64 tests + live ISO.

## ROBIN 6.3: apt/getit update network sources — 2026-12-19

- **APT sources wired into the network:** `apt update`/`getit update` downloads via HTTP/HTTPS the indexes `dists/<suite>/InRelease` (on 404 `Release`) and `dists/<suite>/<komponent>/binary-<arch>/Packages` from apt-type sources (by default Kali `kali-rolling` main/contrib/non-free/non-free-firmware, old sources kept), parses packages (Package/Version/Description/Filename) into a RAM index (max 96 entries) and writes a cache on JRK (`/mnt/jrk/getit-cache.txt`, loaded lazily on list/search/show). One source failing does not erase the others, HTTP status and package count visible in `getit sources`, everything audited in the security log.
- **HTTP redirects:** the stack follows `Location` on 301/302/303/307/308 for GET (max 3 hops, also HTTP→HTTPS), e.g. http.kali.org → a Kali mirror.
- **Managed sources:** `sudo getit sources add <nazwa> <url> [suite] [komponenty]` and `sudo getit sources remove <nazwa>` (a built-in one cannot be removed, duplicates rejected); driver vendor sources (AMD/Intel/NVIDIA/...) are websites, not APT repos — update skips them with a message.
- **Index in commands:** `list|search|show` cover packages from the network index, `upgrade` takes the version from the index when newer than the installed one (Debian-style version comparison), the Programy GUI shows versions from the index. An agent performs update and source changes only with the `getit` permission (observer denied), lockdown blocks update and source changes. Updated `-help`/`man getit` and `man apt` (216 programs, 228 man, `check_help.py` OK).
- **Live image layout:** the kernel exceeded 2 MiB, so the ESP partition moved from LBA 4096 to 8192 (`tools/make_images.py`, installer and Rufus consistent: live image 16384 sectors).
- Honestly: the system does not download `.deb` contents from a remote repo (compressed, foreign architecture) — an index-only package can be listed/searched/previewed, install reports this plainly and audits the denial; a large index (Kali Packages ~86 MB) is parsed only from the start of a 24 KiB buffer with a truncation message; the system does not verify the InRelease signature. Kernel version ROBIN 6.2 → 6.3, README rewritten as a whole.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `make test-qemu` PASS on three architectures; QEMU x86_64 with a local APT repo on the host (10.0.2.2): sources add/remove, apt update (Release OK, 3 packages), list/search/show of an index package, install hello + upgrade to version 2.0 from the network index, denial of installing an index-only package, JRK cache written and read, observer agent denied, administrator agent with `getit` performed update, a 302 redirect of the local repo handled, ROBIN 6.3 live image boot and apt update from disk; ARM and ARM64 regression (virtio-net) apt update from the local repo PASS. Real Kali from this sandbox unavailable (no egress, fake DNS 198.18.x.x) — update reports the source error plainly.

## ROBIN 6.2: an SSH key for every agent — 2026-12-19

- **Every agent has its own Ed25519 SSH key pair:** at boot `agents_init()` assigns keys to all agents from the registry (currently 10: 8 built-in plus network and script), and `agents add` generates a key for a new agent. New implementation `kernel/ed25519.c`/`kernel/ed25519.h` (SHA-512, field arithmetic 2^255−19, Edwards curve, RFC 8032 signing and verification, selftest with an RFC 8032 vector) linked on x86_64, ARM and ARM64.
- **OpenSSH format:** public key `ssh-ed25519 AAAA... <agent>@armanios`, fingerprint `SHA256:...` computed like OpenSSH (SHA-256 of the public key blob, base64 without padding). Commands `agents ssh list`, `agents ssh show [nazwa]`, `agents ssh pubkey [nazwa]`, `agents ssh authorized`, `agents ssh test [nazwa|all]` (real signing and verification) and `sudo agents ssh regen <nazwa|all>` (new pair, generation +1). Fingerprint and generation also visible in `agents list`, `agents builtin` and the selected agent's GUI panel. Updated `-help`/`man agents`, without new programs (216 `/bin` programs, 228 man pages).
- **Private key protected:** the 32-byte seed is never printed or logged; in live only RAM, after installation in `/mnt/jrk/agenci.cfg` only wrapped with ChaCha20 with the crypto key (a separate nonce per agent/generation), and JRK data is additionally encrypted at rest. Import from JRK decrypts the seed, derives the public key and rejects a mismatched entry; missing/rejected keys are repaired and saved. `crypto passwd` rewrites the configuration with a new key, removing an added agent erases the seed from RAM.
- **Permissions and audit:** list/show/authorized show public data; an agent with `security` tests only its own key; regen only human/root via sudo (an agent rejected even with `security`), lockdown blocks regen. Assignment, import, test, regen and denials go to the audit (`agents log ssh`) and security events.
- Honestly: the seed generated from an entropy pool (agent/generation/counter/uptime/RTC-NTP/MAC/network and audit counters/CPU/previous seed and RDRAND on x86_64 when available); without RDRAND unpredictability in QEMU may be weak. Ed25519 is not constant-time. The keys have OpenSSH format, the system's SSH transport is still loopback and incompatible with OpenSSH on the wire. Kernel version ROBIN 6.1 → 6.2, README rewritten as a whole.
- Tests: host Ed25519 selftest (RFC 8032 vector, sign/verify, rejection of a forged signature) OK; clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `check_help.py` OK (216/228), `make test-qemu` PASS on three architectures; QEMU x86_64: boot assigned keys to 10 agents, `agents ssh list/show/authorized`, `agents ssh test all` 10/10, regen without sudo rejected, `sudo agents ssh regen local` changed the fingerprint and generation to 2, an added agent got a key, an agent did not regenerate someone else's key, tested its own and did not test someone else's, `agents log ssh`, `agents -help`/`man agents`, write to JRK RAM, `cat /mnt/jrk/agenci.cfg` showed only the public key and wrapped seed, `persist load` loaded 11 keys with the same fingerprint, removing an agent erased the key; ARM and ARM64 regression with the same SSH scenario PASS.

## ROBIN 6.1: test and repair of the links of all files — 2026-12-19

- **Link audit:** includes (every `#include "..."` has a file), Makefile, README links and paths, `/bin` registry ↔ `-help`/`man`, module handlers in the `kernel.c` dispatcher, desktop icons ↔ logo menu ↔ `/usr/share/applications/*.desktop`, GUI controls ↔ real commands, getit/pip packages, `libs` library registry, `agentlib` agent domains ↔ Python `armanios.*`, generators in `tools/` ↔ generated headers. Runtime in QEMU: `-help` of each of the 216 `/bin` programs.
- **Repaired broken links:** AMD packages from getit (`amd-microcode`, `amdgpu-firmware`, `amd-tools`) had no `-help`/`man` — help entries added (228 man pages); armash builtins intercepted `-help` (`echo -help` printed `-help`, `wc -help` counted stdin) — now help from the registry also for builtins; the Dźwięk icon was missing on the desktop and in the logo menu (nano/msedit also in the graphical menu) — the registry has 32 icons, the menu 32 items, a speaker glyph; `/usr/share/applications` had only 17 of 32 `.desktop` files — all completed with correct `Exec=`; ARM/ARM64 rules in the `Makefile` had no header dependencies (x86_64 lacked `arch.h`/`logo_bitmap.h`) — all `kernel/*.h` are dependencies of every architecture; `tools/make_font.py` was a stub (only printed a message) — a real generator of `kernel/font8x16.h` from DejaVu Sans Mono, header regenerated; the default volume choice in the Dźwięk GUI controls 0% → 70% like the mixer.
- **Outdated descriptions brought to the state of the system:** libssl/agentlib/transport — certificate verified to a CA root (not "no CA"), libusb — UHCI enumeration, getit/pip/security — network source not wired in instead of "no network", network agent — HTTP/HTTPS transport instead of "interface reserved", accounts — JRK persistence after installation; README: 23 agent domains and 22 libraries (was 18/16), a gallery of all 30 screenshots from `docs/`, desktop screenshot regenerated to ROBIN 6.1.
- `tools/check_help.py` extended with links: getit package commands must have `-help`/`man`, the desktop icon count must equal the `.desktop` file count, `.desktop` duplicates detected. Kernel version ROBIN 6.0 → 6.1, README rewritten as a whole to 6.1.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `check_help.py` OK (216 `/bin` programs, 228 man pages, 12 getit commands, 32 icons = 32 `.desktop`), `make test-qemu` PASS on three architectures; QEMU x86_64: `-help` of all 216 programs, builtins `-help`, `amd-microcode -help`/`man`, AMD package installation and running the command, `ls /usr/share/applications` (32), `desktop icons list` (32, Dźwięk slot 31), `libs test` OK, `agents lib` (23 domains), Python `armanios.tls('selftest')`, 6.1 desktop screendump visually verified.

## Cython: renaming the c2py program — 2026-12-19 (without a version bump, ROBIN 6.0)

- At Armani's instruction the C-to-Python translation program is called **Cython**: main command `cython` (`kernel/cython.c`/`kernel/cython.h`, renamed from `c2py.c`/`c2py.h`), and `c2py` remains as an alias accepting the same arguments (`plik.c [-o plik.py]|sample|test|status`). Both names are in the `/bin` registry (`which cython` → `/bin/cython`, `which c2py` → `/bin/c2py`) and have their own `-help`/`man` (216 `/bin` programs, 225 man pages, `check_help.py` OK).
- Program strings under the new name: status `Cython: tlumaczenie C na Python` with a line about the alias, result header `# Przetlumaczono z C przez Cython`, TODO comments and the switch variable (`_cython_switch`), help in the shell `help`. The agent gate for writing `-o` (`kod` permission) covers both names `cython` and `c2py`.
- README refreshed as the whole system to ROBIN 6.0 (Cython section with the alias, counters 216/225, limitations), kernel version unchanged (6.0) — a rename within the stage in which the program was created.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `check_help.py` OK (216/225), `make test-qemu` PASS on three architectures; QEMU x86_64: `cython -help`, `man cython`, `c2py -help`, `man c2py`, `cython test` and `c2py test` 15/15 PASS, `cython status`, `which cython`/`which c2py`, `cython sample` with the Cython header; ARM and ARM64 regression: `cython -help`, `man cython`/`man c2py`, `cython test` and `c2py test` 15/15 PASS, ROBIN 6.0 boot.

## ROBIN 6.0: c2py — C-to-Python translation — 2026-12-19

- **New program `c2py`** (`kernel/c2py.c`, without a desktop icon; 215 `/bin` programs, 224 man pages, `check_help.py` OK): `c2py plik.c` translates a file from JRK to the screen, `c2py plik.c -o plik.py` writes the result to JRK, `c2py sample` a built-in C→Python example, `c2py test` translator selftest (15 checks), `c2py status`. An agent translates with the `odczyt` permission, writing `-o` requires the `kod` permission (gate in `agents.c`).
- **C subset:** `#include` (math.h→`import math`, stdlib.h→`import sys`) and `#define` constants, functions and prototypes (parameters without types), variable and array declarations (also several at once, initializer `{1,2,3}`→`[1, 2, 3]`, `int a[5]`→`[0] * 5`), `if`/`else if`/`else`, `for` to `range` (also `<=`, `>`, `>=`, step `+=k`/`-=k`; an atypical `for` = init+`while`+step comment), `while`, `switch`/`case`/`default` to `if`/`elif`/`else`, `break`/`continue`, `return`, `printf` (`%d/%i/%u/%f/%s/%c/%x/%%`) to `print(f"...")`, `puts`/`putchar`, operators `&&`/`||`/`!` to `and`/`or`/`not`, `true`/`false`/`NULL` to `True`/`False`/`None`, casts `(int)x`→`int(x)`, `strlen`→`len`, `//` and block comments, `main` gets the starter `if __name__ == "__main__":`.
- Honestly: outside the subset (`struct`/`enum`/`union`/`typedef`, pointers, `goto`, the `?:` operator, `do-while` approximated as `while True`) the translator leaves a TODO comment in the result instead of pretending a correct translation. The result is standard Python (CPython, f-strings); ArmaniOS's native `python` does not support f-strings or `__name__`, so not every result will run in the system. Kernel version ROBIN 5.9 → 6.0, README rewritten as a whole to 6.0.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `check_help.py` OK (215/224), `make test-qemu` PASS on three architectures; QEMU x86_64: `c2py -help`, `man c2py`, `c2py test` 15/15 PASS, `c2py sample`, writing `c2py przyklad.c -o przyklad.py` to JRK after mkfs/mount and reading the result, a real `test2.c` file from JRK translated to `test2.py`, missing file reported plainly; ARM and ARM64 regression: ROBIN 6.0 boot, `c2py test` 15/15 PASS.

## CI: QEMU boot test and ARM __aeabi_*divmod fix — 2026-12-19 (without a version bump, ROBIN 5.9)

- **Cause of the ARM timeout in CI:** the pipeline stopped after the line `agents: 8 wbudowanych AI...`, x86_64 and ARM64 passed. `__aeabi_uidivmod/idivmod/uldivmod/ldivmod` in `arch/arm/aeabi.c` were ordinary C functions returning a `{quot, rem}` struct, so they compiled with a hidden sret pointer in `r0` and shifted arguments, while RTABI libcalls of the older Debian clang pass the dividend/divisor in registers and expect the quotient/remainder in registers — the implementation wrote the result to an address equal to the dividend. The first such call at boot is `audit()` in `agents_init()` (`u64 % 10` of the sequence number), hence the hang exactly after the agents line. Locally the newer clang expands division inline (Cortex-A15 has UDIV), so boot worked and the bug was invisible.
- **Fix:** division cores in C with the result via pointers (`aeabi_*divmod_core`) plus naked RTABI wrappers in assembly returning the result in registers (32-bit `r0/r1`, 64-bit `r0-r1/r2-r3`); `__aeabi_uidiv/idiv` call the cores. Verified with a bare-metal harness calling the wrappers exactly like RTABI libcalls (uidivmod/idivmod/uldivmod/ldivmod, boundary values `2^64-1`, `INT64_MIN/-1`, division by zero: 11/11 OK in QEMU ARM) and wrapper disassembly.
- **New `tools/test_qemu.py` and `make test-qemu` target** (`QEMU_TIMEOUT`, default 30 s per architecture): boot x86_64/ARM/ARM64 **sequentially** (the shell polls serial in a loop, parallel QEMU on a weak runner starve ARM TCG), wait for the `armani@armanios:~$` prompt and only then `uname -m` (characters sent during boot can be lost in the UART FIFO), the response checked as a separate line with the architecture name, on timeout printing the last 40 serial lines, `--arch` and `--verbose`. `.gitlab-ci.yml` installs `qemu-system-x86 qemu-system-arm` and runs `make test-qemu` after the build.
- README refreshed as a whole (test-qemu in building/rules, CI and the RTABI convention in the distribution section, repo structure), kernel version unchanged (5.9), without new programs (214 `/bin` programs, 223 man pages, `check_help.py` OK).
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `python3 tools/test_qemu.py --timeout 30` and `make test-qemu`: x86_64 PASS, ARM PASS, ARM64 PASS (the whole under a second locally); the FAIL path checked with `--timeout 0` (exit code 1, last serial lines). The final proof for the older clang will be the pipeline after the push — locally there is no bookworm clang, but the RTABI harness reproduces exactly the calling convention that hung CI.

## LICENSE: author ArmaniJRK — 2026-12-19 (`46c12ed`, without a version bump)

- Changed the author in `LICENSE` (MIT) from `Armani` to `ArmaniJRK` at Armani's instruction.

## ROBIN 5.9: disk management — full Disk Director in the style of Acronis — 2026-12-19

- **Disk Director** (`disks`, aliases `dyski` — a new program in `/bin` with `-help`/`man`, `diskdirector`, `acronis`; 214 `/bin` programs, 223 man pages, `check_help.py` OK): a structural plan of pending operations (max 12) with validation of operations and arguments — `sudo disks op create [MiB] [fs]|delete|format|resize|move|convert|split|merge|label|check [pN] [wartość]` (Polish aliases utworz/usun/formatuj/rozmiar/przenies/konwertuj/podziel/polacz/etykieta/sprawdz), `disks plan`, `disks undo [ostatnia|wszystko]`, partition selection `disks part pN`/`select-part`, `disks list|status`, `disks properties` with details of the selected partition (start LBA, size, FS, MBR type, boot, label, free space) and `disks check [pN]` as a real read (MBR signature 0x55AA, ranges, partition overlap, FS detection by signatures — new `fs_detect_drive` also works on sdb).
- **Apply real where safe:** the live disk `/dev/sda` always simulation/write denial (check = a real read); `/dev/sdb` (target, non-live) real MBR table edits via `drivers_disk_write_sector_drive` with read-back verification — create in a free slot after the last partition, delete, resize, move, split into two, merge with the next contiguous one, format = partition type + zeroing the first sector, convert = type change, label = a label registry in RAM shown in the table, check = MBR/FS report; apply errors reported plainly, failed operations stay in the plan. `/dev/ram0`: real JRK format, label and check. Without sudo there is no `op`/`apply` (all aliases, also `dyski`); plan/apply/denials in the security audit. An agent performs Disk Director mutations (`op`/`apply`/`undo`/`gui plus|minus`, also nested `sudo disks op` from GUI buttons) only with the `dyski` permission, reading also requires `dyski`; denials audited.
- **GUI in the style of Acronis Disk Director** (screendump `docs/dyski.png`): dark blue header, toolbar of 11 operations (Utworz/Usun/Formatuj/Rozmiar/Przenies/Podziel/Polacz/Etykieta/Sprawdz/Zastosuj/Cofnij), disk list on the left with selection, a graphical partition bar with an unallocated segment and the selected partition, table Partycja/FS/Rozmiar/Boot/Etykieta/Status, pending operations panel, status bar (selected disk/partition, plan, sudo/audit), at the bottom the shared 5.7 GUI controls (disk dropdown, +/- partition). PS/2 mouse click: the toolbar adds an operation to the plan with a real `sudo disks op ...` command, Zastosuj/Cofnij, clicking a disk selects the disk, clicking a bar segment selects the partition. Text lines (serial/ARM) consistent with the GUI. Updated `-help`/`man` disks/dyski/diskdirector/acronis, kernel version ROBIN 5.8 → 5.9, README rewritten as the whole system to 5.9.
- Honestly: move changes only the MBR entry, **without copying data**; resize/merge do not enlarge the filesystem; format does not do a full mkfs of a foreign FS (type + zeroing the 1st sector); labels live in RAM (MBR has no labels) and disappear after reboot; GPT (protective entry 0xEE) only read/check, without editing; ram0 one JRK volume (outside format/label/check operations unavailable); MBR edits only x86_64 ATA on the target disk.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`, `check_help.py` OK (214/223); QEMU x86_64 with a second 256 MiB MBR disk: `disks`, select sdb, properties/check, denial of `op` without sudo, plan create 64 + split p1 + label p1 DANE + check, `sudo disks apply` (create p2, split p1→32+32, label, check OK), merge/resize/format fat32 with undo of the last one, move p2 to 160 MiB + convert ntfs + delete (MBR verification also from the host: p1 64 MiB + p2 FAT32 32 MiB, signature 0x55AA, sda untouched), delete simulation on sda, label/check on ram0, Polish aliases via `dyski`, agent without `dyski` denial of op/plan/gui plus, agent with `dyski` gui plus added an operation; **PS/2 mouse click**: the Sprawdz toolbar added check to the plan (sudo password on serial), clicking a segment selected the partition, clicking a disk selected sda; screendump `docs/dyski.png` visually verified; ARM/ARM64 serial regression (`disks -help`, `disks`, `man dyski`, `op check`/plan/apply, ROBIN 5.9 boot).

## ROBIN 5.8: Brave — full look and functionality — 2026-12-19

- The **Brave** browser like in the screenshot of Armani's real Brave: tab bar (active white with the lion and title, `x`, `+`), address bar (back/forward/refresh/home/star, Shields shield in the address field), **Shields/Rewards/VPN/menu** icons on the right (VPN green after enabling), bookmarks bar, `brave://welcome` page with a purple-pink gradient, hills, decorations, a large lion, a "Privacy. By Default." card, a blue "Set Brave as default browser" button and "Skip"; screendump `docs/brave.png`. Private mode has a dark tab bar and a label.
- Real functions in `kernel/fs.c`: **tabs up to 8** with back/forward history per tab (`brave tab new [adres]|close [n]|list|<n>`, `back|forward|reload`), **bookmarks** up to 12 (`bookmark add [adres]|list|open <n>|remove <n>`, star), global **history** 16 entries (`history [clear]`), **downloading** HTTP/HTTPS/Tor to `/mnt/jrk` (`download [adres]`, `downloads [clear]`, file name from the address, 4 KiB buffer), **settings** `brave://settings` (Shields/Rewards/VPN on|off, `search-engine brave|google|duckduckgo`, `zoom 50-200`, `bookmarks-bar on|off`, `default`), pages `brave://newtab|bookmarks|history|downloads|rewards|shields|vpn|version`, **private mode** (`private on|off`, history not saved), searching from the address bar (`search <tekst>`, an address without a scheme = a domain or a query), `find <tekst>`, `status`. Homepage still **`https://pl.xhamster.com`** (`home`, `homepage [adres|reset]`). After installation homepage, settings and bookmarks persistent in `system.cfg` on JRK (configuration buffer 8 KiB); in live RAM. Brave network commands for agents only with the `siec` permission.
- PS/2 mouse click in the Brave bar: tabs and `x`, `+` new tab, back/forward/refresh/home/star, Shields/Rewards icons, clicking VPN toggles the Tor transport, menu opens settings, the welcome button sets the default, Skip opens a new tab. Brave GUI controls (5.7): dropdown of pages home/welcome/newtab/settings/bookmarks/history/downloads/rewards/shields/vpn, `+ Karta`/`- Karta` buttons. Updated `-help`/`man brave` and `man przegladarka`, without new programs (213 `/bin` programs, 222 man pages, `check_help.py` OK). Kernel version ROBIN 5.7 → 5.8, README rewritten as a whole.
- Honestly: the rendering engine is the HTTP/HTTPS page body text (TLS 1.3, CA store) and .onion/Tor via tornet — without HTML/CSS/JS, images and video; Rewards without a BAT wallet and payouts (balance 0); VPN without a WireGuard tunnel (enabling = Tor transport); Shields a switch with an illustrative counter, not a content filter; downloading limited by a 4 KiB buffer and requires a mounted JRK.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings; QEMU x86_64 serial: `brave -help`, `man brave`, status, welcome, new settings tab, tab list, example.com bookmark, bookmarks/history, back/forward, shields off, rewards on, vpn on/off, settings, zoom 125, search-engine duckduckgo, private on/off, tab close, homepage `https://pl.xhamster.com`; downloading from a local host HTTP server to JRK (`test.txt` 21 B, `ls`/`cat /mnt/jrk/test.txt`, `brave find hello` 1 occurrence); **PS/2 mouse click**: `+` opened a new tab, clicking VPN enabled the Tor transport; screendump `docs/brave.png` visually verified; ARM regression (welcome, settings tab, bookmark, status, help) and ARM64 (welcome, shields off, rewards on, history, man), ROBIN 5.8 boot.

## ROBIN 5.7: shared GUI controls of all programs — dropdowns and +/- buttons — 2026-12-19

- In a similar way to the Agents panel (5.6) **all GUI programs** were polished (30 applications; Agents keep their own panel): every window has at the bottom a controls bar with a **selection field as a dropdown menu** — options with `[x]`/`[ ]` checkboxes, clicking the field opens/closes, clicking an option selects, clicking outside the menu closes — and **`+`/`-` buttons** (add/remove, enable/disable, next/previous depending on the program). Fields include: Dyski (disk, partition +/-), Sieć (link auto/lan/wifi/usb/off, + Wlacz/- Wylacz), Pliki/MC/Archiwa/editors (folder/file/archive, creation and deletion), Snake (level), Bezpieczeństwo (auto-update, lockdown +/-), Brave (page, + Zakladka), Zadania (process, start/kill), Urządzenia (rescan/hardware), Instalator (language), Atom (file, + Terminal), Programy (package, + Instaluj/- Usun via getit), Remmina/PuTTY (protocol, + connection/session and deletion; added the missing `putty remove`), Dźwięk (volume %), Szachy (mode, new/undo), Gemini/Grok/Claude/ChatGPT (status, chat/log out), Proton Mail (folder, message/delete), GIMP (color, layer/undo), VLC (tempo, next/previous), GOM Audio (equalizer), Zegar (time zone), Ustawienia (language/keyboard), Rufus (scheme/FS).
- Selection and buttons run **real program commands** (a template with the selected value, mutations via sudo where required; the `desktop_gui_handle` dispatcher in `kernel.c` stands behind the agent gates and `users_authorize`, before program handlers, so that `brave gui dropdown` is not an address). Equivalent commands: `gui dropdown|choose <wartosc>|plus|minus|status` (active window), `gui <aplikacja> ...`, `<aplikacja> gui ...`; the serial/ARM text panel shows `[wartość v]`, `[+] [-]` fields and the open menu. Updated `-help`/`man gui` and `man putty`, without new programs (213 `/bin` programs, 222 man pages, `check_help.py` OK). Kernel version ROBIN 5.6 → 5.7, README rewritten as a whole, screendumps `docs/brave-gui.png`, `docs/programy-gui.png`, `docs/net-gui.png`, `docs/ustawienia-gui.png`.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings; QEMU x86_64: `brave gui dropdown`, `net gui choose wifi`, `programy gui dropdown/choose`, `remmina gui plus/minus` (adding and removing a connection), `putty gui plus/minus`, `dzwiek gui choose 50`, `gui -help`; **PS/2 mouse click**: the Sieć selection field opened the menu, clicking the `wifi` option ran `net link wifi`, clicking `[+]` ran `net up`; Brave/Programy/Sieć/Ustawienia screendumps with an open menu visually verified; ARM regression (`net gui dropdown/choose/status`, `gui -help`) and ARM64 (`programy gui status/plus`) on serial, ROBIN 5.7 boot.

## ROBIN 5.6: polished Agents GUI interface — dropdowns and +/- buttons — 2026-12-19

- Large **Agenci AI** panel (920×660, like Brave/Atom): agent list with click selection and ON/off state on the left, selected agent and form on the right. **Selection fields as dropdown menus:** list filter, selected agent's permission (options with `[x]`/`[ ]` checkboxes, clicking an option toggles the permission and the menu stays open), new agent kind (10 options) and new agent role. **`+`/`-` buttons:** large `+ Dodaj` / `- Usun` add an agent with a free name `agentN` with the selected kind, role and checked permission (starts disabled) or remove the selected one; small `[+]`/`[-]` by the permission field grant/revoke it; a separate Włącz/Wyłącz button. Clicking a field opens/closes the menu, clicking an option selects, clicking outside the menu closes without action.
- Commands equivalent to clicks: `agents gui dropdown filter|kind|role|perm|close`, `agents gui choose <wartość>`, `agents gui status`, `sudo agents gui plus|minus|perm-plus|perm-minus|toggle` (also `perm-choose <uprawnienie>`); mutating ones require sudo/root (gate in `users.c`, agents will not run them), audit and lockdown as with `agents add/remove/perm`, built-ins cannot be removed, no button will grant the `agenci` permission. The text panel (serial/ARM) shows the same `[wartość v]`, `[+] [-]` fields and the open menu. Updated `-help`/`man agents`, without new programs (213 `/bin` programs, 222 man pages, `check_help.py` OK). Kernel version ROBIN 5.5 → 5.6, README rewritten as the whole system, screendump `docs/agenci.png`.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`; QEMU x86_64: filter/kind/role/permission dropdowns and `choose`, `perm-minus`/`perm-plus` on `siec`, `plus` added `agent1` (python, observer, `[x]siec`, disabled), `minus` removed it, denial of `plus` without sudo and denial of removing the built-in `local`, PS/2 mouse click into the permission field opened the menu, clicking the `siec` option toggled the checkbox via sudo, panel screendump with the menu open and closed; ARM/ARM64 regression on serial (dropdown, choose, perm-/+, plus/minus, help).

## ROBIN 5.5: Brave homepage — 2026-12-19

- Set `https://pl.xhamster.com` as the default homepage of the Brave browser (the initial address of the Brave window). Commands `brave home` (open the homepage via HTTPS/Tor depending on transport), `brave homepage` (show), `brave homepage <adres>` (change) and `brave homepage reset` (restore the default), alias `przegladarka home|homepage`; updated `-help`/`man brave` and `man przegladarka`. After installation the homepage saved in `/mnt/jrk/system.cfg` (`brave_homepage`) and loaded after reboot, in live only RAM. Agents may `brave home` only with the `siec` permission. Kernel version ROBIN 5.4 → 5.5, README rewritten as the whole system.

## ROBIN 5.4: persistence after installation, USB/Wi-Fi, MP3/H.264 parsers, CA store, network agent transport — 2026-12-19

- **Persistence after installation:** the JRK of the disk partition (MBR type `0x4A`, LBA 12288) is loaded and mounted at boot, writes write-through (only changed sectors); configuration in `/mnt/jrk/system.cfg` (accounts with password hashes, current user, language, keyboard, time zone, wallpaper, volume/mute/startup sound) and `/mnt/jrk/agenci.cfg` (agents with roles/permissions/enabled, provider/model/endpoint; API keys only RAM, never to disk), both with a checksum. Dynamic accounts up to 8 (`sudo useradd/userdel`, `passwd` persistent after installation, `/etc/passwd` and `/etc/sudoers` from current accounts), the installer writes an account with a password (hash) and configuration to the target disk's JRK, commands `persist status|save|load|sync` and alias `trwalosc`. Changing the crypto password writes a verifier in the JRK superblock (after reboot startup locked until `sudo crypto unlock`), persistent ChaCha nonce counter. In live state still only RAM.
- **USB:** real UHCI host (reset, frame list/QH/TD, EP0 control transfers, enumeration of descriptors/classes/strings, hubs with recursive enumeration), `lsusb`/`usb` rescan; EHCI/xHCI port status from MMIO (PORTSC), EHCI/xHCI transfers unimplemented, OHCI only detection.
- **Wi-Fi:** 802.11 management frame parser (beacon/probe response: SSID/BSSID/channel/RSN/privacy) and WPA2-PSK (SHA-1/HMAC/PBKDF2 4096, PMK, 802.11i vector in `iw selftest`), `iw connect <ssid> [haslo]` derives the PMK without printing the key, alias `wifi`; no card MAC driver or firmware, QEMU does not provide WLAN — radio scanning and association unavailable, reported plainly.
- **MP3/H.264 honestly:** real parsers (MP3: ID3v2, MPEG frames, bitrate/sample rate/channels/duration/Xing; H.264: Annex B NAL, SPS Exp-Golomb with profile/level/resolution), `codecs probe <plik JRK>`, tests on synthetic streams; **there is no MP3 sample decoder or H.264 pixel decoder**.
- **TLS CA store:** 32 Mozilla roots in `kernel/ca_store.h` (generator `tools/make_ca_store.py`), X.509 chain verification in `kernel/x509.c` (RSA PKCS#1 v1.5 and ECDSA P-256/P-384, SHA-256/384/512, Montgomery up to 4096 bits, SAN/wildcard, validity, BasicConstraints), command `cacerts count|list|selftest` (alias `ca-store`), result in the TLS/curl report; no CRL/OCSP or CertificateVerify verification, RSASSA-PSS/Ed25519 reported as unsupported. Large bignum structures as static (kernel stack 16 KiB; ARM overflowed in ECDSA).
- **Network agent transport:** the `network` agent can be enabled (`sudo agents enable network`, operator + `siec`, also `agents exec network`), `agents ask <tekst>` sends to the selected provider (Ollama/LM Studio/custom HTTP POST JSON; OpenAI-compatible/Claude/Gemini HTTPS POST with a key from RAM), `agents network status|probe <host> [port]|ask`, `sudo agents endpoint <url>`; HTTP/HTTPS POST in the stack (`netstack_http_post/https_post`, `tls_https_post`). Agent management and keys still only human/root.
- New programs `useradd`, `userdel`, `persist`, `trwalosc`, `usb`, `wifi`, `cacerts`, `ca-store` with `-help`/`man` (213 `/bin` programs, 222 man pages, `check_help.py` OK), updated help including `passwd`, `agents`, `lsusb`, `iw`, `tls`, `curl`, `codecs`, `installer`. Kernel version ROBIN 5.3 → 5.4, README rewritten as a whole, screendump `docs/pulpit.png` after reboot of the installed system.
- Tests: clean `make` x86_64/ARM/ARM64 without warnings, `make images`; QEMU x86_64 live→disk 64 MiB installation and reboot: JRK from `/dev/sda` LBA 12288, language en/keyboard en-gb/time zone Europe/London/wallpaper off/added agent and network enabled/provider+endpoint preserved, wallpaper and password change after installation survived another reboot (new sudo password works, old rejected); agent transport to a local Ollama-style endpoint on the host (TCP probe open, `agents ask` HTTP 200 with a response); USB UHCI: HID keyboard + hub + mass storage behind the hub, xHCI ports with a mouse; `iw selftest`, `codecs test`, `tls selftest` OK; X.509 chain verified on the host on its own CA (RSA leaf ← ECDSA P-384 intermediate ← RSA root: verified, wrong host and damaged leaf rejected; real HTTPS to the internet from QEMU unavailable in this environment — host egress only via a MITM proxy); ARM/ARM64 regression to the shell (persist live/RAM, iw/codecs/tls/cacerts, lsusb honestly without a controller, enabling the network agent).

## ROBIN 5.3: AMD64 support — 2026-12-19

- Added AMD64 system support: new `kernel/amd.c` detects an AMD processor via CPUID (vendor `AuthenticAMD`, brand, family/model/stepping, long mode, NX, SSE/AVX/AES, L1/L2 cache, cores) and SVM/AMD-V with SVM features (revision, ASID, nested paging), scans PCI for an AMD/ATI GPU (vendor `1002`) and AMD chipset (`1022`). Programs `amd-info [cpu|svm|gpu|chipset|all]`, `amd-gpu [list|status]` and alias `amd64` with `-help`/`man` (205 `/bin` programs, 214 man pages), registry drivers `amd-cpu`/`amdgpu`/`amd-chipset`, libraries `libamd`, `libamd-cpu`, `libamdgpu`, `libhip` in the `libs` registry, getit source `amd` and packages `amd-microcode`, `amdgpu-firmware`, `amd-tools`. Honestly: detection and report, without amdgpu acceleration, ROCm/HIP, SVM hypervisor or microcode loading. Kernel version ROBIN 5.2 → 5.3, README refreshed as a whole, clean `make` build on x86_64/ARM/ARM64, QEMU x86_64 test with an AMD EPYC CPU (AuthenticAMD, SVM available, nested paging), ARM/ARM64 regression (AMD64 reported as absent).

## ROBIN 5.2: wallpaper with a white eel — 2026-12-19

- Set the desktop wallpaper with a white eel (green eyes, dark green background) as the default: graphics converted by `tools/make_wallpaper.py` to a 256×192 RGB565 bitmap in `kernel/wallpaper_bitmap.h`, the kernel scales it bilinearly to the 1024×768 framebuffer, frame shifted down and right so the eel's head is visible under the terminal window and next to the resource monitor; icons, menu, bar and monitor drawn on top. Commands `wallpaper status|set|off` and alias `tapeta` with `-help`/`man` (202 `/bin` programs, 211 man pages), `off` returns to a solid background. Kernel version ROBIN 5.1 → 5.2, README refreshed as a whole, screendump `docs/pulpit.png` from QEMU x86_64, ARM/ARM64 regression (wallpaper/tapeta commands; text desktop, wallpaper on the x86_64 framebuffer), clean `make` build on three architectures.

## CI: gcc as the linker driver — 2026-12-19 (`1bf905e`, without a version bump)

- Restored `gcc libc6-dev` to `.gitlab-ci.yml` together with `-Wl,--no-pie` in the `Makefile`: clang from the `debian:bookworm-slim` image calls gcc as the linker driver for the x86_64-elf target, so without gcc the pipeline failed on `Executable "gcc" doesn't exist`, and with gcc alone (without `--no-pie`) it linked as PIE and failed on `R_X86_64_32` relocations. Verified locally a clean `make` build on x86_64, ARM and ARM64 and `python3 tools/check_help.py` (OK: 200 `/bin` programs, 209 man pages); the GitLab pipeline result after this commit not yet confirmed.

## CI: linker --no-pie — 2026-12-19 (`1a90f43`, without a version bump)

- Added `-Wl,--no-pie` to the linking rules in the `Makefile` (x86_64, ARM, ARM64, HOOD BIOS/UEFI) and temporarily removed gcc from `.gitlab-ci.yml`; removing gcc turned out to be wrong for Debian and was reverted in `1bf905e`.

## Makefile: -fno-pic for CI — 2026-12-19 (`d8ba30b`, without a version bump)

- Added `-fno-pic` (beside `-fno-pie`) to `CFLAGS` in the `Makefile` after a GitLab pipeline error with `R_X86_64_32` relocations when linking the x86_64 kernel.

## CI: AEABI runtime for ARM32 — 2026-12-19 (without a version bump, kernel ROBIN 5.1)

- Fixed the next stage of the GitLab pipeline: x86_64 already built correctly, but ARM32 failed on `undefined symbol: __aeabi_uldivmod` and `__aeabi_memcpy`, because the older clang from `debian:bookworm-slim` emits AEABI runtime calls, and the kernel links with `-nostdlib`. Added `arch/arm/aeabi.c` with its own implementations (32/64-bit signed and unsigned division with remainder, `__aeabi_memcpy/memmove/memset/memclr` with 4/8 variants and AEABI argument order, 64-bit shifts and multiplication), linked only in the ARM32 build via the `Makefile`; without compiler-rt/libgcc. Logic verified with a host test (boundary division, signs, memory, shifts), `python3 tools/check_help.py` OK (200/209), clean `make` on x86_64, ARM and ARM64, ARM boot in QEMU to ROBIN 5.1. README supplemented about the AEABI runtime.

## CI: gcc as the linker driver — 2026-12-19 (`1bf905e`, without a version bump)

- Restored `gcc libc6-dev` in `.gitlab-ci.yml`: Debian clang calls gcc as the linker driver even with `-fuse-ld=lld`, so without gcc the pipeline failed on `Executable "gcc" doesn't exist`; together with `-Wl,--no-pie` x86_64 started building.

## CI: linker without gcc, --no-pie — 2026-12-19 (`1a90f43`, without a version bump)

- Added `-Wl,--no-pie` to kernel linking in the `Makefile` (Debian clang/gic linked as PIE, which gave `R_X86_64_32` relocation errors).

## Makefile: -fno-pic for CI — 2026-12-19 (`d8ba30b`, without a version bump)

- Added `-fno-pic` (and `-mcmodel=small` for x86_64) to the kernel flags in the `Makefile` against relocation errors in CI.

## Repo repair and README from scratch — 2026-12-19 (without a version bump, kernel ROBIN 5.1)

- Repaired and verified the repository: `git status` clean before work, no nested `system-operacyjny/` folder in the repo, `.gitlab-ci.yml` contains `gcc libc6-dev` (clang calls gcc as the linker; without this the GitLab pipeline failed on `Executable "gcc" doesn't exist`). `README.md` written from the beginning as the whole system in version ROBIN 5.1 (project rules, architectures and building with required gcc, distribution and the private startup voice with the clean ISO rule for a public release, HOOD/logo/voice, desktop with icon auto-arrangement and bar order, armash and accounts, JRK and encryption, getit/apt/pip/.deb/.exe/Win32/DOS, AI agents with kod/biblioteki permissions and self-learning, chess, AI applications and Proton Mail, multimedia and codecs, TCP/IP/HTTPS/IPv6/Tor network with a daemon and NTP ntp.zegar.umk.pl, Python and libraries with VirusTotal CLI, security, tasks/devices/disks/pendrive/Rufus, BIOS/UEFI installer, clock/time zones, languages and keyboard, hardware, repo structure and honest limitations). Verified `python3 tools/check_help.py` (OK: 200 `/bin` programs, 209 man pages) and a clean `make` build on x86_64, ARM and ARM64. Zip package built with contents at the top of the archive, without `.git/`, `build/` and a nested folder.

## CI: gcc for the clang linker — 2026-12-19 (`ba8939a`, without a version bump)

- Fixed the GitLab pipeline: added packages `gcc libc6-dev` to `.gitlab-ci.yml`, because clang in the `debian:bookworm-slim` image calls gcc as the linker and the build failed on `Executable "gcc" doesn't exist`.

## ROBIN 5.1 — 2026-12-19

- Desktop icon auto-arrangement: a registry of 31 GUI application icons in the kernel, an automatic slot grid (column 1: 14 slots every 48 px, column 2: 11 slots every 56 px, column 3/bottom: 6 slots; without going under the terminal/monitor window or the taskbar), labels drawn on top of tiles, icon click from the current position also after sorting. Commands `desktop icons arrange [on|off]|sort nazwa|kategoria|domyslna|status|list|save|load|reset|move <aplikacja> <x> <y>` (aliases `gui icons`, `pulpit ikony`, `desktop sort/arrange`), sorting by name or category (then name), manual layout via `move`/`arrange off`, `arrange` restores the grid. Desktop menu: clicking an empty desktop spot or `desktop menu` (items Autorozmieść ikony / Sortuj wg nazwy / Sortuj wg kategorii / Zapisz układ ikon / Resetuj układ ikon, mouse click or `desktop menu 1-5`). Layout saved to `/mnt/jrk/desktop-icons.txt` when JRK is mounted, otherwise a RAM snapshot; `load` loads from JRK or the snapshot, `reset` returns to the default layout. Kernel version bumped 5.0 → 5.1, -help/man 200/209 (`desktop`/`gui` updated), README updated as a whole, screenshot `docs/pulpit.png` (icons sorted by name + desktop menu), QEMU x86_64 tests + ARM/ARM64 regression.

## ROBIN 5.0 — 2026-12-19

- AI agents got permissions to edit and fix code in the system and add new libraries: new permissions `kod` and `biblioteki` (aliases `code`/`libs`, by default agent-admin and agent-operator, observer without; human/root manages via `sudo agents perm`, agent management still only human). Commands `kod`/`code` (`list|show|write|append|fix <plik> <stary> <nowy>`) edit code files on JRK without an interactive editor, and `zapisz`/`nano`/`msedit`/`atom` require the `kod` permission from an agent. Commands `libs add <nazwa> <wersja> <opis>` / `libs remove <nazwa>` add a library to the registry (visible in `libs list`/`show`, without duplication) and save its source on JRK; a system one cannot be removed. Lockdown mode blocks agents from code editing and adding libraries, every change and denial goes to the audit (`agents log`, `security log`). Honestly: an added library is a RAM registry entry + source on JRK, the kernel does not load it as machine code. Kernel version bumped 4.9 → 5.0, -help/man 200/209, README updated as a whole, QEMU x86_64 tests + ARM/ARM64 regression.

## ROBIN 4.9 — 2026-12-19

- Added a Rufus-like program for creating a bootable USB medium: **Rufus / ArmaniRufus** (`rufus`/`armanirufus`, desktop icon next to Ustawienia, logo menu, GUI window 31 with fields like in Rufus, taskbar only when running, screenshot `docs/rufus.png`). ISO/img image selection (built-in `armanios-live.iso` or a JRK file, `rufus sample` creates a test image), pendrive `/dev/sdb` (live disk `/dev/sda` rejected), partition scheme MBR/GPT, target system BIOS/UEFI/BIOS+UEFI (GPT requires UEFI), DD/ISO mode, filesystem FAT32/NTFS/exFAT (ESP always FAT), volume label to the ESP BPB, cluster, quick format, bad block checking. Real writing with ATA PIO sectors with a warning about erasing the pendrive's whole contents, only `sudo rufus write ZAPISZ`, an AI agent without a human does not write, audit; for GPT a real GPT table (protective MBR 0xEE, EFI PART header with CRC32, ESP + data entries, backup copy), for MBR boot flag + 55AA, after writing read-back CRC32 verification (`rufus verify`). Kernel version bumped 4.8 → 4.9, -help/man 198/207, README updated as a whole, QEMU x86_64 tests (GPT/UEFI write + OVMF medium boot, MBR BIOS+UEFI write + BIOS boot, screendump) and ARM/ARM64 regression (GUI/status, writing honestly unavailable).

## ROBIN 4.8 — 2026-12-19

- Languages to choose in settings and during installation: Polish (`pl`, default) and English (`en`), and keyboard layout kinds the same for both languages (`pl` programmer QWERTY, `pl-qwertz` typist, `en-us`, `en-gb` — choice independent of language). Ustawienia GUI (desktop icon, logo menu, click `[PL]` in the bar, click a language/layout row), commands `language`/`jezyk`, `keyboard`/`klawiatura`, `ustawienia`/`settings` (`gui|status|list`, change `sudo language set pl|en` / `sudo keyboard set <układ>` only human, agents read), installer steps 1–2 (`installer lang pl|en`, `installer keyboard <układ>`, saved to `instalacja.txt`), the taskbar shows the layout `[PL]`/`[EN-GB]` between `[LAN]` and the date, PS/2 maps keys per layout (QWERTZ Y/Z, en-gb symbols; Polish AltGr outside the ASCII console), `/etc/locale.conf` and `/etc/vconsole.conf`, choice in live RAM. Kernel version bumped 4.7 → 4.8, -help/man 196/205, README updated as a whole, screenshots `docs/ustawienia.png` and `docs/instalator-jezyk.png`, QEMU x86_64/ARM/ARM64 tests.

## ROBIN 4.7 — 2026-12-19

- Time zone setting in clock settings: Zegar GUI (desktop icon, logo menu, click date/time in the bar, click a zone row), by default Europe/Warsaw (CET/CEST), a list of 19 zones with current offset and EU/US/AU/NZ DST rules, commands `clock`/`timezone`/`timedatectl`/`zegar` (`gui|status|list`, change `sudo timezone set <strefa>` only human, agents read), `/etc/localtime`. RTC/NTP keep UTC; the taskbar, `date`, clock GUI and `ntp sync` show the local time of the selected zone, and NTP synchronization sets the system clock in RAM. Kernel version bumped 4.6 → 4.7, -help/man 190/199, README updated as a whole, screenshot `docs/zegar.png`, QEMU x86_64/ARM/ARM64 tests (ntp sync without a response in the sandbox: outgoing UDP blocked).

## ROBIN 4.6 — 2026-12-19

- Order of the right side of the taskbar corrected at Armani's request: speaker icon and `[Dzwiek: ..%]`, then the active link icon, then the connection name `[LAN]` / `[Wi-Fi]` / `[Modem USB]`, at the end date and time. The link icon thus stands between `[Dzwiek]` and the connection name; clicking the icon or name still opens the Sieć GUI, clicking the speaker or `[Dzwiek]` opens the mixer. Kernel version bumped 4.5 → 4.6, README updated as a whole, screenshots `docs/pulpit.png` and `docs/pasek-wifi.png` refreshed.

## ROBIN 4.5 — 2026-12-19

- Added this `CHANGELOG.md` file with all changes in the repo from the beginning (based on `git log` and ROBIN kernel versions), the rule of appending an entry after every commit recorded in `AGENTS.md` and README, and `README.md` rewritten from scratch as the whole system. Kernel version bumped 4.4 → 4.5.

## Commit history

- **2026-12-19** (`9c63df0`) — ROBIN 4.4: GIMP+VLC+GOM Audio multimedia and codec registry (GIMP GUI graphics editor RAM canvas 64x48 layers tools filters undo PPM/BMP export to JRK PPM reading without XCF, VLC GUI video player list/subtitles/tracks/tempo, GOM Audio GUI audio player list/equalizer, desktop icons third column menu bar windows 26-28, codecs/kodeki registry of 19 video/audio/image codecs with status full/header/registry=no decoder and container recognition by header MP4/MKV/WebM/AVI/Ogg/WAV/FLAC/MP3, libavcodec/libavformat in libs, honestly without H.264/H.265/VP9/AV1/AAC/MP3/FLAC/Vorbis/Opus decoders - playback is a timeline and report), -help/man 186/195, README whole, QEMU x86_64+ARM+ARM64 + live ISO boot + screendumps docs/gimp.png docs/vlc.png docs/gom.png
- **2026-12-19** (`465b9e9`) — ROBIN 4.3: Armani's voice startup sound at boot (private asset private/startup_voice.h ADPCM mono 22050 outside the public repo via .gitignore, regeneration tools/make_startup_voice.py, decoder+resampling 48kHz stereo and AC97 DMA queue 32 buffers with poll without blocking boot/shell, command startup-sound on|off|play|stop|status enabled by default mute stops, without the asset a normal build and a report of its absence, live ESP moved LBA2048->4096 because kernel >1MiB and installer LIVE_SECTORS 12288), -help/man 179/188, README whole, QEMU x86_64 AC97 WAV full 48s correlation 0.994 + BIOS/UEFI live + ARM/ARM64 regression honestly without AC97
- **2026-12-19** (`be9e45a`) — ROBIN 4.2: active link icon in the bar by the clock (LAN Ethernet plug / Wi-Fi wave arcs / USB modem, label [LAN]/[Wi-Fi]/[Modem USB], clicking the icon or label opens the Sieć GUI, LAN detection from e1000/virtio-net link, net status shows the link type, simulation net link wifi|usb|lan|off with an asterisk and return to auto, honestly no 802.11 stack or USB modem enumeration, agents simulation only with the siec permission), -help/man 178/187, README whole, QEMU x86_64 e1000 + ARM/ARM64 virtio-net + live boot + screendumps docs/pulpit.png and docs/pasek-wifi.png
- **2026-12-19** (`18c6b96`) — ROBIN 4.1: Tor daemon in the system (service tor start/stop/restart/status/bootstrap, local SOCKS5 127.0.0.1:9050 in the kernel process for tornet/Brave/curl --tor without an external daemon, relay directory seed TEST-NET + refresh from an HTTP consensus parser r/s/w signatures unverified, circuit selection guard->middle->exit bandwidth weights /16+family exclusions, tor circuit [new]/log/config/upstream, libtor library in the libs registry, start/stop/upstream only human sudo agents siec status/circuit/catalog/curl with audit, honestly: no Tor cells ntor/CREATE2 a real circuit via upstream SOCKS5 by default 10.0.2.2:9050 without upstream CONNECT rejected without pretending anonymity), -help/man 178/187, README whole, QEMU x86_64/ARM/ARM64 user-net test SOCKS+HTTP .onion/consensus + live img/iso boot
- **2026-12-19** (`393433a`) — ROBIN 4.0: Proton Mail GUI (desktop/menu/bar icon, mailbox and folders Odebrane/Wyslane/Szkice/Kosz, list/reading/writing-drafts/local sending/searching/deleting, local RAM session login without a password, E2E OpenPGP honestly inactive and nothing sent to Proton, agents only security and login/send only human with audit, armanios.mail library), -help/man 177/186, README whole, QEMU x86_64/ARM/ARM64 + live boot and screendump docs/protonmail.png
- **2026-12-19** (`2d12ec3`) — ROBIN 3.9: system libraries (libc/libm/libcrypto SHA-256/SHA-1/MD5/base64/libz CRC32+RLE/libjson/libxml/libsqlite KV RAM+JRK/libpng/libjpeg headers/libnet sockets/libssl TLS/libusb/libaudio/libgui/libagent) with a libs list|show|test registry and Python modules hashlib/base64/sqlite3/urllib/socket/ssl/xml/image and VirusTotal CLI vt/virustotal-cli (local offline sample analysis: hash/type/entropy/heuristics, test sample, API key only RAM without echo, upload only human POTWIERDZAM and honestly unavailable without POST/x-apikey, agents only with the security permission with audit), terminal programs without desktop icons, -help/man 175/184, README whole, QEMU x86_64/ARM/ARM64 + live img/iso boot
- **2026-12-19** (`2191c71`) — ROBIN 3.8: HTTPS/TLS 1.3 (X25519+ChaCha20-Poly1305, certificate unverified - no CA), Tor and the tornet library (SOCKS5 to a Tor daemon, .onion v3 SHA3-256, agent API), IPv6 (link-local EUI-64, SLAAC/RA, NDP, ICMPv6 ping6, DNS AAAA), Brave https/.onion/tor, curl --tor, programs ping6/ipv6/tls/tornet/tor -help/man, agents only with the siec permission, README whole, QEMU x86_64/ARM/ARM64 user-net + screendump docs/brave-https.png
- **2026-12-19** (`4c8aa21`) — ROBIN 3.7: TCP/IP stack (Ethernet/ARP/IPv4/ICMP/UDP/DHCP/DNS/TCP/HTTP), e1000 + virtio-net, firewall, Brave http
- **2026-12-19** (`7a63ea4`) — AI applications GUI Gemini/Grok/Claude/ChatGPT with existing/Google/new account login (local RAM session, without network, passwords not saved) and USB pendrive: mass-storage detection, mount /mnt/usb, system installation to a pendrive via the installer (sudo+INSTALUJ, warning about erasing), kernel ROBIN 3.6, README whole, -help/man, QEMU x86_64/ARM/ARM64 + live installation to a pendrive and screendumps
- **2026-12-19** (`2c945a5`) — Chess GUI+terminal and agent self-learning: full logic (castling/en passant/promotion/checkmate/stalemate/draws), minimax alpha-beta 2-3, agent vs agent and tournament via permissions with audit, each agent's TD weights (material/mobility/king/center) RAM+JRK, PGN, Szachy icon on the desktop, kernel ROBIN 3.5, README whole, -help/man, QEMU x86_64/ARM/ARM64 + screendump docs/szachy.png
- **2026-12-19** (`813fb00`) — CI for GitLab: building the ROBIN kernel on x86_64/ARM/ARM64 and check_help, so the pipeline does not fail on Auto DevOps
- **2026-12-19** (`8bddd82`) — ArmaniOS_ROBIN_v.3.4.0.iso distribution and repo preparation for GitHub: README whole version 3.4 and distribution section, MIT license, .gitignore of images, live images outside git history, BIOS+UEFI ISO verified by QEMU boot
- **2026-12-19** (`9091613`) — Agents GUI: all agents with filter all/built-in/added/enabled/disabled, selection, Dodaj/Wlacz/Wylacz/Usun/Uprawnienia buttons with mouse clicks, agents list/gui [filtr], select, remove (built-in only disable, added removed), add with kinds and permissions, sudo and audit, kernel ROBIN 3.4, README whole, -help/man, tested QEMU x86_64/ARM/ARM64 + live screendump
- **2026-12-19** (`73b8e56`) — Built-in AI agents all 8 at once, kernel ROBIN 3.3: local operator, library, python, serial, provider stub, administrator, observer, installer with roles/permissions/audit, agents builtin [nazwa] with an example task, Agenci GUI shows built-ins, README whole, -help/man, tested QEMU x86_64/ARM/ARM64
- **2026-12-19** (`9182a1f`) — Kernel ROBIN 3.2: Kill process in the GUI task manager (selection, button, mouse click, sudo, confirmation of system ones, audit), BusyBox with applets ls/cat/echo/cp/mv/rm/mkdir/ps/kill/grep/sed/awk/sh, uname, ROBIN kernel name in boot/logo/desktop/uname/proc/version/os-release, README written from scratch as a whole thematically, -help/man 145/154, tested QEMU x86_64/ARM/ARM64 + BIOS live screendump
- **2026-12-19** (`c947afe`) — Legacy and modern hardware, sound icon in the bar: kernel 3.1, ISA/COM/LPT/floppy/SB16 DSP/NE2000, NVMe/xHCI USB3/Wi-Fi 6/6E/7/BT5/GPU Intel-AMD-NVIDIA/Thunderbolt/TPM/SecureBoot/virtio, GUI mixer with a speaker icon in the bar next to network and clock, HOOD BIOS loader fix (chunks+unreal mode, kernel >576KiB), -help/man 143/152, tested QEMU x86_64 SB16/NE2000/xHCI/NVMe/AC97 + ARM/ARM64 + BIOS live
- **2026-12-19** (`cfb8717`) — Sound, hardware detection and .inf drivers: kernel 3.0, AC97 PCM DMA 48kHz 440Hz tone verified WAV in QEMU, Intel HDA and virtio-sound detection, PC speaker, sound/alsamixer/aplay/speaker-test without icons, hardware detection in live and installation with a hardware/installer hardware report and newest-wins selection, devmgr rescan, .inf installation in the device manager (Provider/Class/DriverVer/HWID PCI, matching, sudo, audit, duplicate rejected), -help/man 141/150, tested QEMU x86_64 AC97/HDA + ARM/ARM64 + BIOS live
- **2026-12-19** (`3f18126`) — Remmina GUI, PuTTY, usb-modeswitch, macchanger, adb: kernel 2.9, Remmina remote desktop RDP/VNC/SSH/SPICE with a connection list and desktop icon, PuTTY SSH/telnet/serial sessions with an icon, SSH via kernel loopback (putty ssh armani@localhost, remmina connect dom-ssh), RDP/VNC/telnet honestly unavailable without a TCP/IP stack, usb-modeswitch list of controller/devices and Huawei/ZTE/Sierra/Option/Alcatel/Qualcomm modem rules with switch sudo and audit, macchanger Current/Permanent MAC, change sudo -r/-m with validation and audit, restoring -p, the new MAC seen by ifconfig, adb devices/version/shell/install/push/pull honestly no devices, agent permissions security for MAC/USB/adb, SSH sessions only human, -help/man for 6 programs (check_help 134/143), tested QEMU x86_64/ARM/ARM64 + BIOS live + screendumps docs/remmina.png docs/putty.png
- **2026-12-19** (`cb2bd5c`) — Minimal Win32/DOS layer: kernel 2.8, PE loader mapping sections to RAM and resolving kernel32/user32/msvcrt imports to stubs (GetStdHandle/WriteConsoleA/W/WriteFile/ExitProcess/MessageBoxA/W/printf/puts/Sleep), x86-64 subset emulator running on x86_64/ARM/ARM64, DOS .com and MZ .exe environment with INT 21h AH=02/09/40/4C, commands win32/dos/dosbox-stub/wine/przyklad-win32 with -help/man, examples hello-win32.exe/hello.com/hello-dos.exe in JRK, installers still sudo+INSTALUJ, security log audit, minimal scope honestly not Wine/DOSBox, tested QEMU x86_64/ARM/ARM64
- **2026-12-19** (`04e86e4`) — apt=getit alias: kernel 2.7, default alias apt=getit in armash (visible in alias) and a /bin/apt program redirecting to getit (update/list/search/show/install/remove/upgrade/sources/drivers/gui, apt gui = program list, apt install ./plik.deb), permissions like getit (install/remove/upgrade sudo, an AI agent requires the getit permission, denial audited), apt -help and man apt; tested QEMU x86_64/ARM/ARM64 (alias, apt update, sudo apt install calc, apt list/sources/gui, observer agent denial, after perm getit hello installation)
- **2026-12-19** (`c0391d6`) — System management libraries for AI agents: kernel 2.7, 18 domain libraries (system/getit/apt/pip/disks/network/security/agents/tasks/devices/files/crypto/ssh/installer/window/desktop/logs/update) in the kernel/agentlib.c registry, commands agents lib/agentlib with script examples, the Python armanios module extended with all domains (+libs/help, available without import), C API agent_api_run/agent_api_gate/agent_api_current, permission gate for nested commands from Python/armash in an agent context (denial+audit), agent management/accounts/ssh client/installer run always only human/root, @agent protocol without shell expansion, agentlib -help/man; tested QEMU x86_64/ARM/ARM64 (observer agent: list OK, install denial, after perm getit installation+calc 42, agents enable denial)
- **2026-12-19** (`883b0b3`) — .exe files as installers and JRK support: kernel 2.6, PE/COFF recognition (MZ/PE, machine x86-64/i386/ARM64/ARM, sections, subsystem, entry, PE32/PE32+), .exe installer flag in a JRK inode + 0755 mode visible in ls, running .exe as the default installer action, installer exe/wine with sudo and INSTALUJ confirmation and audit, przyklad-exe creates setup.exe PE/COFF with an ArmaniOS payload installing hello-win to JRK/RAM, real Windows binaries honestly rejected without a Win32/Wine compatibility layer, exeinfo/wine/przyklad-exe with -help/man, tested QEMU x86_64 BIOS live + ARM/ARM64
- **2026-12-19** (`13788bc`) — .deb packages and .sh scripts: kernel 2.5, .deb installer handling (ar: debian-binary/control.tar/data.tar, control metadata, data.tar files, a command from usr/bin in /usr/bin) via getit/apt (alias apt=getit) and dpkg -i/-l/-r/--info/--contents/--example with a built-in przyklad.deb, getit/apt installation flag by default on .deb files in JRK (visible in ls), .sh scripts run by default as an armash program (./skrypt.sh and skrypt.sh from JRK/PATH, arguments $1.., executable flag + chmod +x|-x, shebang #!/bin/armash), apt/dpkg/chmod with -help/man, fixed DOS 8.3 alias overflow onto the JRK nonce, tested QEMU x86_64/ARM/ARM64
- **2026-12-19** (`31b38bd`) — nano and msedit text editors: kernel 2.4, nano in the style of GNU nano (^G/^O/^W/^K/^X) and msedit in the style of Microsoft Edit (File/Edit/Search menu, Ctrl+S/F/K/Q), line numbers, arrow cursor, search, saving JRK files, VFS virtual files read-only, icons and GUI windows on the desktop, -help/man, screenshot docs/nano.png, tested QEMU x86_64/ARM/ARM64 (creation/editing/saving JRK, cat confirms)
- **2026-12-19** (`b9292d8`) — Identical logo and Kali repo in getit: kernel 2.3, logo from Armani's video reproduced as a 1-bit 201x214 bitmap drawn by the kernel (kernel/logo_bitmap.h, proportions from the front frame, without pasting a video frame) on the loading screen and bar instead of START, the Kali Linux repository added to getit sources beside the existing ones (old ones not removed), packages kali-themes/kali-wallpapers/kali-menu on the getit list with -help/man (downloading without TCP/IP honestly a stub), screenshots docs/logo-boot.png and docs/pulpit.png, tested QEMU x86_64 screendump + ARM/ARM64
- **2026-12-19** (`6ade424`) — -help and man help for all programs: kernel 2.2, every program supports -help/--help/help and man <program> (kernel/help.c registry, 115 /bin programs + getit commands, 120 /usr/share/man/man1 pages, ls/cat of pages in VFS, help available without sudo and for agents with read), the rule recorded in README and AGENTS.md, tools/check_help.py guards coverage; tested QEMU x86_64/ARM/ARM64 (brave/getit/armash/halt -help, man brave/getit/armash, unknown man, ls/cat man1)
- **2026-12-19** (`4e9cc9f`) — Disk Director and Programy getit/pip: kernel 2.1, Acronis-style GUI disk management (disk list, graphical partition bar, operations create/delete/format/resize/move/convert as a plan, live disk protected by simulation, real JRK format), Programy GUI store with a getit and python-pip list (statuses in colors), getit upgrade newest-wins, pip install/--upgrade of Python modules RAM/JRK with import, -help/man of new programs, screenshots docs/dyski.png and docs/programy.png; also contains the parallel -help/man (1.9) and logo/bar (2.0) stages from the working tree, tested QEMU x86_64/ARM/ARM64
- **2026-12-19** (`4cacf14`) — ArmaniOS logo: loading screen and bar instead of START, kernel 2.0 (white gothic monogram in a spiky shield drawn with kernel shapes, rotation animation + progress bar on the x86_64 framebuffer, textually ARM/ARM64, logo at the left end of the taskbar instead of the START button, clicking/command menu opens the application menu, programs logo/menu/start with -help and man, screenshots docs/logo-boot.png, docs/pulpit.png, docs/menu-logo.png, tested QEMU x86_64 screendump + ARM/ARM64)
- **2026-12-19** (`303cd85`) — Agents to choose, PS/2, Bluetooth/WLAN, armash and Atom: kernel 1.8, AI provider catalog (OpenAI/Claude/Gemini/Meta/Grok/Mistral/DeepSeek/Qwen/Ollama/LM Studio/custom, selection+model, API key only RAM without echo, transport stub without TCP/IP), PS/2 i8042 keyboard and mouse polling (shell, cursor, clicking icons/windows, sendkey/mouse test in QEMU), ethernet/bluetooth/wlan drivers (PCI detection, bluetoothctl/iw/iwconfig/ifconfig), installer: choice of getit updates and 3rd party drivers (AMD/Intel/NVIDIA/Broadcom/Marvell/Realtek/Qualcomm/MediaTek, vendor getit sources, configuration in JRK), armash shell /bin/armash default (variables/export/aliases/history/pipes/redirections/.sh scripts), Atom GUI (file tree, README.md tabs, Open Terminal Here, terminal panel, desktop icon)
- **2026-12-19** (`e02f464`) — Brave like real Brave: kernel 1.8, tab bar Welcome to Brave + x/+, address bar back/forward/refresh/Shields/brave://welcome, Shields/Rewards/VPN/menu icons, window buttons on the right, start page purple-pink gradient + large orange lion + Privacy. By Default. + Set Brave as default browser/Skip drawn with its own shapes on the framebuffer, HTTP/HTTPS/Tor transport in the window and textually, screenshot docs/brave.png, tested QEMU x86_64 screendump + ARM/ARM64
- **2026-12-19** (`e697366`) — Taskbar only running programs: kernel 1.7, the bottom bar shows only the active (highlighted), minimized (:min) and covered by another window (:zasloniete), icons of non-running ones stay on the desktop, closing removes from the bar and promotes the covered window, network icon and clock on the right, tested QEMU x86_64/ARM/ARM64 + screendump
- **2026-12-19** (`f9ab558`) — Defensive Aircrack-ng/ettercap/wifite, Midnight Commander and archives: kernel 1.6, own network audit (scan/analyze/checklist/password, offensive commands rejected and audited, agents only with the siec/security permission), mc two panels + GUI with JRK operations, JRKAR1 archive manager create/list/extract + GUI, MC/Archiwa icons on the desktop
- **2026-12-19** (`1374e4d`) — Default encryption and password audit: kernel 1.5, ChaCha20 for JRK data at rest (crypto status|lock|unlock|passwd, key from a password, lock erases the key and blocks JRK, re-encryption on password change), hashcat/john only audit of own passwords/hashes (identify/audit/check/benchmark, agents only with the security permission)
- **2026-12-19** (`1bdb1b0`) — Graphical installer in live: kernel 1.4, Zainstaluj ArmaniOS icon on the desktop and in HOOD, GUI wizard (language, target disk, ESP+HOOD+JRK partitions, user/password, summary, progress bar), real ATA PIO master->slave installation with a JRK partition, boot from the installed disk tested in QEMU, root/sudo + INSTALUJ confirmation, an agent without human confirmation does not install
- **2026-12-19** (`a80b510`) — Native Python and window buttons: kernel 1.3, a Python subset interpreter in the kernel (REPL, -c, JRK scripts, libraries math/random/time/os/sys/json/string + armanios module), window buttons [_][[]][X] MINIMALIZUJ/MAKSYMALIZUJ/ZAMKNIJ on the framebuffer and textually, window close|minimize|maximize|restore|list, window state in the taskbar
- **2026-12-19** (`94aef65`) — SSH: kernel 1.2, ssh client and sshd loopback server (handshake, host key fingerprint in RAM, password/key auth authorized_keys, shell session with account permissions, audit, sshd disabled by default, agent only with the security permission, ssh-keygen/ssh-copy-id, external hosts honestly no TCP/IP)
- **2026-12-19** (`49d7e68`) — Task and device manager, HTTP/HTTPS/Tor transport: kernel 1.1, cooperative task model (ps/kill/taskmgr focus), task and device GUI with desktop icons, devmgr enable/disable, net transport http|https|tor used by Brave
- **2026-12-19** (`1a60c91`) — Filesystems and JRK: kernel 1.0, FS detection by signatures (FAT/exFAT/NTFS/ext/ISO9660/UDF/HFS+/APFS/btrfs/XFS/F2FS/squashfs), blkid/fs list, new default FS JRK (mkfs.jrk/fsck.jrk/mount, ramdisk /mnt/jrk, DOS 8.3 + Unix), AOSP Material-style icons, Brave GUI browser with a desktop icon
- **2026-12-19** (`e4eb8cd`) — Folder tree and application icons: kernel 0.9, virtual tree in RAM (ls/cd/pwd/tree/cat, /etc/os-release, /proc, /var/log/audit.log), programs hidden in /bin and /usr/bin, desktop only application icons (Terminal/Dyski/Siec/Agenci/Bezpieczenstwo/Pliki/Snake), GUI file manager, Snake game WASD/arrows
- **2026-12-19** (`771c660`) — Agenci AI GUI: kernel 0.8, desktop application with an agent list, adding agents (agents add), detailed per-agent permissions (agents perm) enforced in the @agent/@agent:nazwa protocol, per-agent audit, revoke
- **2026-12-19** (`95f8713`) — Users and superuser: kernel 0.7, /bin and PATH=/bin:/usr/bin, root/armani accounts, su/sudo/passwd, admin permission gate, agent-admin like sudo, su/sudo audit
- **2026-12-18** (`452f7f9`) — Disks and NTP UMK: kernel 0.6, testdisk/gparted (ATA PIO MBR/GPT reading), disk and connection GUI, auto-hiding bar with a network icon and clock, ntp.zegar.umk.pl
- **2026-12-18** (`cdf4830`) — LXDE-style desktop and network: kernel 0.5, Atom terminal, monitor on the right, VBE framebuffer, ifconfig/iwconfig/nmap/net, e1000/virtio-net MAC, 4GiB mapping
- **2026-12-18** (`c31ca9b`) — Native hardening and auto-update: kernel 0.4, stack canary, W^X/NX x86_64, integrity, lockdown, agent rate-limit, auto-update flag with a manifest
- **2026-12-18** (`d4aabc3`) — VM/sandbox and AI-administrator agents: hypervisor detection, agents local/serial/network/script, roles and audit
- **2026-12-18** (`3c6996c`) — Device drivers: newest-wins registry without duplication, CPU/PCI/GPU/USB/timer/RTC/PS2/ATA, virtio-mmio on ARM
- **2026-12-18** (`3588a1b`) — HOOD: BIOS and UEFI boot, live version (disk+ISO), menu and hood command
- **2026-12-18** (`55adac5`) — getit: native APT-style package manager (built-in repo, RAM)
- **2026-12-18** (`b5dfdac`) — ArmaniOS 0.1: kernel x86_64/arm/arm64, serial shell, QEMU

