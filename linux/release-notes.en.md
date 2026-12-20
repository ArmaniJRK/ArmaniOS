# ArmaniOS amd64 — release notes

Installable ArmaniOS ISO for an amd64 (x86_64) laptop and a
virtual machine. The live image boots via BIOS and UEFI, logs the
`armani` account in automatically to the LXDE desktop and lets you
install the system to disk with the Calamares graphical installer
(the "Install ArmaniOS to disk" icon on the desktop).

## What the image contains

- Debian 13 (trixie) with the ArmaniOS overlay, the amd64 Linux
  kernel, Wi-Fi/Ethernet firmware and Intel and AMD microcode.
- **LXDE** desktop by default (XFCE selectable in LightDM),
  white-eel wallpaper on a dark-green background, boot logo
  unchanged.
- All 32 GUI applications from the ROBIN desktop as icons on the
  LXDE desktop, plus Aptitude, Text Editor, Photos and Resources
  (37 icons in total, including Wine). Every icon launches a real
  program of the Linux edition; equivalents (e.g. Disks → GNOME
  Disks, Atom → Geany, Rufus → GNOME Multi-Writer, GOM Audio →
  Audacious) are honestly named in the icon description.
- **Brave** from the official repository (full Chromium engine,
  plugins), **VLC** and mpv/FFmpeg/GStreamer for music and video,
  **GIMP** and ImageMagick for photo editing, Proton Mail, Gemini,
  Grok, Muse and ChatGPT through Brave.
- **Wine** (`wine`/`wine64`/`wine32:i386`/`winetricks`):
  Windows `.exe` programs, the Wine desktop icon opens
  `winecfg`. Original desktop icons: native package icons and the
  ChatGPT/Gemini/Grok/Claude/Proton Mail/Atom/Rufus/GOM/Wine
  logos.
- System resources widget on the right side of the desktop
  (Conky): clock with date, CPU/RAM charts and bars, disk,
  network and processes.
- **aptitude** package manager next to apt, NetworkManager,
  PipeWire, CUPS, Bluetooth, disk tools
  (GNOME Disks, GParted), Remmina, PuTTY, Midnight Commander.
- ArmaniOS agents as the `armani-agents` systemd service (agent
  registry, **self-learning for everything** — 24 domains of the
  whole system, Q-learning/TD + EMA + Elo, `armani-agents learn
  raport|agent|train|reward`, learning from LLM/optimize/sysinfo/
  chess/Snake, `optimize` eco with the least possible resources,
  audit; the `agents` account with limited sudo), command
  `armani-agents list|learn raport|train|llm list|status|pull|chat|chess|snake|optimize|audit|sysinfo`.
  Every agent is a separate user **`agent-<name>`**
  (UID 2000+, agent type, not a human: nologin, locked password,
  no sudo, hidden in LightDM; the human is
  `armani`/`root`) and as that user generates its own
  ArmaniOS API key: `sudo -u agent-<name> armani-agents
  api key generate` (key shown once, only SHA-256 kept in state,
  valid for half a year; account list: `armani-agents user list`).
  Eco: Conky every 2 s, `vm.swappiness=10` (sysctl overlay),
  daemon domain training only under low load.

The bare-metal **ROBIN 8.4** kernel (x86_64/ARM/ARM64, platform
registry amd64/arm64/armhf/riscv64) is developed in the same
repository; this amd64 ISO is the installable Linux edition,
not the ROBIN kernel on real hardware.

- **Agent scripts and compilation (8.4):** `armani-agents code
  langs|create|compile|run` — agents create scripts, compile
  programs from libraries and repositories (apt/pip/cargo/npm/gem)
  and program in all languages: sh, Python, Cython, C,
  C++, Rust, Go, Kotlin, Ruby, JavaScript/Node.js, Java, Perl,
  PHP, Lua and HTML (real Debian compilers in the ISO, files
  in `/var/lib/armani-agents/code/<agent>/`, half-year grant,
  audit). One agent's mistake teaches the others: a shared
  lesson registry (`armani-agents learn lessons`, manually
  `code teach`), a warning before repeating a command.

## Live account

- login: `armani`, password: `armani` — change the password after
  installation.

## File verification

- In the root of this ISO there are `release-notes.md` (this file,
  Polish) and `release-notes.en.md` (English) as well as
  `iso.sha256` with SHA256 sums of the live payload
  (`live/filesystem.squashfs`, `live/vmlinuz`, `live/initrd.img`,
  `release-notes.md`, `release-notes.en.md`). After mounting the
  ISO, check: `sha256sum -c iso.sha256` in the mounted image
  directory.
- The SHA256 sum of the **whole ISO file** cannot be inside the
  same ISO (adding a file changes the sum), so it is given
  externally: in the `ArmaniOS_amd64.iso.sha256` file
  (copy: `iso.sha256`) published together with the ISO in the
  release and appended at the end of the external copy of
  `release-notes.md` / `release-notes.en.md`.
  Check after downloading: `sha256sum -c ArmaniOS_amd64.iso.sha256`
  in the directory with the ISO file.
- The same note is also in the installed system:
  `/usr/share/doc/armanios/release-notes.md` (and
  `release-notes.en.md`).

## Limitations

- Image without a Secure Boot signature — on some laptops Secure
  Boot must be disabled in UEFI.
- Calamares installation on a real laptop still requires
  confirmation on hardware; the image was verified by booting in
  QEMU to an LXDE session.
- Linux-edition agents are a local registry + self-learning for
  everything (24 domains) + audit, with full LLM models: Ollama
  locally (Llama/Mistral/Qwen/DeepSeek after
  `armani-agents llm pull`) and the Claude/Gemini/Grok/Codex APIs
  with the user's key; closed-model weights are not in the ISO.
