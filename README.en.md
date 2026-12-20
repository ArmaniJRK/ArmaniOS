# ArmaniOS — ROBIN kernel 8.5

[Wersja polska](README.md) · [CHANGELOG](CHANGELOG.md) · [CHANGELOG (EN)](CHANGELOG.en.md)

ArmaniOS is an operating system built from scratch according to
Armani's specification, feature by feature. One bare-metal C kernel named
**ROBIN** (current version **8.5**) supports three architectures
(x86_64, ARM, ARM64), and the installable Linux edition four
platforms (amd64, arm64, armhf, riscv64; registry: `platform list`),
a graphical desktop, the **armash** shell, the **getit** package manager
(alias `apt=getit`), its own **JRK** filesystem, AI agents as
administrators, TCP/IP networking with HTTPS, IPv6 and Tor, **SELinux
MAC targeted**, **ring 3 userspace with an ELF64 loader** (x86_64),
an **HTML/CSS/JavaScript browser engine** powering Brave,
**kernel/userspace/hybrid application classification** with a ring 3
application runtime, the **Rust, Kotlin, Ruby, JavaScript,
Java, Node.js and HTML languages** in userspace, **75 multimedia
codecs and VLC/GOM playlists**, **full
functionality of the classified programs** (all 263
`/bin` programs have a classification, library
and getit/pip package dependencies, an `appclass full` audit and fetching
of missing packages with `appclass ensure`), **all
security features built into the kernel** (W^X/NX, SMEP/SMAP/UMIP,
retpoline/CET, IBRS/STIBP/SSBD/IBPB, CSPRNG, image
integrity, a ring 3 syscall filter, SELinux, lockdown) and
**cross-language libraries** (`crosslib`: one ABI for
C, Python, Rust, Kotlin, Ruby, JavaScript, Java, Node.js
and HTML, the same result in every language; a ring 3 runtime
on x86_64, a kernel fallback on ARM/ARM64) and the **Google
Cloud CLI** (`gcloud`/`gsutil`/`bq`, the getit package
`google-cloud-cli`: project/account/region configuration,
an OAuth2 token only in RAM, real Google API calls
over HTTPS and loading agents' SSH public keys
into Google Cloud OS Login), **git-repo** (`repo`/`git-repo`,
the getit package `git-repo`: managing multiple git repositories
with an XML manifest as in Android — init/sync/list/status/
manifest in `/mnt/jrk/.repo`), **git** (a local repository
`/mnt/jrk/.git` with a SHA-256 commit chain, the getit package
`git`) and **AI agents' access to git, git-repo, gcloud,
every programming language, libraries and all
programs** under separate `git`/`gcloud`/
`jezyki`/`biblioteki`/`programy` permissions and an audit of every execution
(`agents access`), an **agent-managed-oriented system**
(**AgentOS**, `agentos`/`agentctl`: system goals
and a task queue, an autonomy policy of
`manual|supervised|agent-managed`, execution through
permissions/SELinux/audit, a human veto) with **self-learning
algorithms for every agent for everything** (a UCB/epsilon-greedy
bandit, Q-learning/TD, EMA, Elo for **24 domains
of the whole system**; every agent command — success, a permission
denial and an unknown command — trains the profile in the proper
domain, not only chess/Snake) and
**agent-agent chess** (`agentos chess`, a tournament/league,
alpha-beta minimax and TD weights after a game), **improving the system
by agents with as few resources as possible**
(`agentos optimize`: eco mode, batched learning writes to JRK,
small buffers, cheap audits with a cost in bytes) and **agents'
Snake** (`agentos snake turniej`, `snake auto`: each agent
plays on its own with BFS to the food or greedily, fixed buffers,
a step limit) and **full LLM models for every agent**
(`agentos llm`: open Llama/Mistral/Qwen/DeepSeek weights locally
through Ollama in the Linux edition, closed Claude/Gemini/
Grok/Codex models through an API with the user's key), **agents'
scripts and programs in all languages** (`agentos code`:
an agent creates a script, compiles and runs programs
from libraries and repositories — armash/Python/Cython/C/Rust/
Kotlin/Ruby/JavaScript/Node.js/Java/HTML in the kernel, real
gcc/g++/rustc/go/javac/kotlinc/node/ruby/perl/php/
lua compilers in the Linux edition), **teaching other agents from
mistakes** (a shared lesson registry: one agent's mistake lowers
the others' domain Q and warns against repeating the command)
and **agents built into the kernel and at the same time
users** (`agent-<nazwa>`, one identity, two views;
`agentos identity`), who **teach others from experience**:
an agent that has already done something shares its success with novices
in the domain (an experience registry, `agentos learn experience`)
and **improved
application GUI**: a yellow-green
window theme (yellow backgrounds and selection fields, green title bars,
frames and buttons), dropdown selection menus and clickable
`+`, `-` and `Wykonaj` buttons in every application
with an interface. At startup a local build can play Armani's private
voice, and when the system shuts down a synthesized
**owl** hoots ("hu-hu" through AC97).

The system runs live from RAM and can be installed with a graphical
installer onto a disk or a USB stick. After installation, accounts, passwords,
settings, agents and their SSH keys are persistent on the disk's JRK partition
and come back after a reboot.

![ArmaniOS desktop](docs/pulpit.png)

## Release 7.0.0

The current public release is a **clean ISO without the private startup
voice**, built solely from the code in the repository.
Release v7.0.0 replaces the previous release v6.5.0:

- file: `ArmaniOS_ROBIN_v7.0.0.iso`
- the SHA256 sum is given together with the ISO file in the release notes
  (`release-notes-v7.0.0.md`) and in the file
  `ArmaniOS_ROBIN_v7.0.0.iso.sha256`
- the ISO boots through BIOS (El Torito) and UEFI; the same live image
  also works as a BIOS+UEFI bootable disk (ESP partition)
- the private asset `private/startup_voice.h` is outside git
  (`.gitignore` covers `private/`, `build/`, `*.iso`, `*.img`);
  images built locally with this asset contain the voice and are **not**
  suitable for a public release — the release ISO is built after
  temporarily moving the asset aside and verified by booting in QEMU

The most important changes of the recent stages: network sources for
`apt`/`getit update` (6.3), SELinux MAC targeted compatible
with the userspace interface 3.12 (6.4), the owl's voice at system
shutdown (6.5), a memory map, a page allocator, an exception IDT,
ring 3, the `int 0x80` syscall and an ELF64 loader (6.6) and an
HTML/CSS/JavaScript engine in the ring 3 userspace runtime connected to
Brave (6.7) and kernel/userspace/hybrid application classification,
a ring 3 application runtime, classification during getit/.deb/.exe/pip
installation and the Rust/Kotlin/Ruby/JavaScript/Java/
Node.js/HTML languages (6.8) and a full registry of VLC/GOM video/audio
codecs and M3U playlists (6.9) and full functionality
of all classified programs: 251/251 classification,
library/package dependencies, `appclass deps|full|ensure|verify`
and the `tools/check_full.py` check, real DEFLATE/inflate
(zlib/gzip) in libz, PNG/GIF/BMP pixel decoders in GIMP,
WAV PCM/G.711 playing through AC97 DMA, `.deb` from `.tar.gz`,
tar/tar.gz/zip archives (`tar`/`zip`/`unzip`) and HTTP/HTTPS
gzip+chunked (7.0) and all security features built
into the kernel and the `crosslib` cross-language libraries (7.1)
and the Google Cloud CLI `gcloud`/`gsutil`/`bq` (7.2) and
a yellow-green GUI with dropdown menus and
`+`/`-`/`Wykonaj` buttons (7.3) and agents' SSH keys loaded
into Google Cloud OS Login (7.4) and git-repo `repo`/`git-repo`
with an XML manifest (7.5) and git and agents' access to git/
git-repo/gcloud/languages/libraries/all programs under
permissions and audit (7.6) and AgentOS: an agent-managed
system, self-learning of every agent for everything (24 domains)
and agent-agent chess (7.7) and support for other
ARM/arm64/armhf/riscv64 platforms: the `platform` registry in the kernel
and a multi-platform build of the installable Linux edition
`linux/build-iso.sh` (7.8) and agents improving the system
with as few resources as possible (`agentos optimize`, eco)
and playing Snake (`agentos snake`, 7.9, after release v7.0.0).
Release v7.0.0 covers stages 6.6–7.0
and replaces the previous public release v6.5.0.
Full history: [CHANGELOG.md](CHANGELOG.md).

## Linux edition for a laptop, VM and other platforms (amd64/arm64/armhf/riscv64)

Next to the bare-metal ROBIN kernel (tested in QEMU) the repo has an
**installable Linux edition based on Debian 13 (trixie)** — for a
normal installation on an old laptop, a virtual machine
or ARM hardware, where agents play the main role and Armani
logs in once in a while. Platforms (the registry in the kernel:
`platform list|show <arch>|current|test`):

| Platform | Browser | Boot | Notes |
|---|---|---|---|
| amd64 (x86_64) | **Brave** from the official repo (Chromium extensions) | BIOS + UEFI | laptop/VM, Intel/AMD microcode |
| arm64 (aarch64) | **Brave** from the official arm64 repo | UEFI / U-Boot | ARM laptops, VMs, SBCs with UEFI |
| armhf (ARMv7) | Chromium from Debian (Brave does not release armhf) | UEFI / U-Boot | lightweight SBCs; Raspberry Pi requires the vendor's firmware |
| riscv64 | Chromium from Debian | UEFI / U-Boot | experimental; the ROBIN kernel has no riscv64 port |

Every platform provides **VLC** for music and video, **GIMP** for
photo editing in a GUI, the lightweight **LXDE** desktop as the default (XFCE
as an alternative in LightDM; live logs the `armani` account in
automatically straight into LXDE), the **aptitude** package manager
next to apt, NetworkManager, PipeWire and the graphical **Calamares**
installer (the "Zainstaluj ArmaniOS na dysk" icon on the live
desktop). The LXDE (and XFCE) desktop has a **wallpaper with a white eel**
on a dark green background (`/usr/share/backgrounds/armanios/`,
PCManFM and LightDM configuration in the overlay) and **all
32 GUI applications from the ROBIN desktop** as `.desktop` icons
(`linux/overlay/etc/skel/Desktop/`, copied to the
`armani` account and by Calamares to the installed system):
Terminal, Dyski, Sieć, Agenci AI, Bezpieczeństwo, Pliki,
Snake, Szachy, Brave, Zadania, Urządzenia, Zainstaluj
ArmaniOS, Midnight Commander, Archiwa, Atom, Programy, nano,
msedit, Zegar, Ustawienia, Remmina, PuTTY, Gemini, Grok,
Muse, ChatGPT, Proton Mail, GIMP, VLC, GOM Audio, Rufus
and Dźwięk — plus additional Aptitude, Edytor tekstu and Zdjęcia
(37 icons in total, with the Zasoby and **Wine** icons —
`wine`/`wine64`/`wine32:i386`/`winetricks` for Windows
`.exe` programs, the Wine icon opens `winecfg`; on amd64
with the i386 architecture). The desktop icons are **original**:
native Debian package icons (Brave, VLC, GIMP, Audacious,
GNOME Disks, Remmina, PuTTY, Calamares etc.) and the original
ChatGPT, Gemini, Grok, Muse, Proton Mail, Atom, Rufus,
GOM and Wine logos in `usr/share/icons/hicolor/128x128/apps/`
(`armani-*.png`). On the right side of the LXDE desktop
runs a **system resources widget (Conky)**: a clock with the date,
CPU/RAM graphs and bars, disk, network (download/upload)
and the heaviest processes (refresh every 2 s — eco, half
the wake-ups); it starts automatically with the session
(`etc/skel/.config/autostart/`, configuration
`etc/skel/.config/conky/conky.conf`), and the Zasoby icon lets
you run it again. The GUI applications' functionality is strengthened by
Debian stacks and libraries: **FFmpeg + GStreamer**
(plugins-base/good/libav) and **mpv** for audio/video codecs,
ImageMagick for graphics, File Roller and p7zip for archives,
GParted and Baobab for disks, GVFS/Tumbler/ffmpegthumbnailer
for file previews, Mesa/Vulkan for 3D graphics, CUPS
and Simple Scan for printers and scanners, Blueman/BlueZ for
Bluetooth and Noto fonts. Every icon launches a real program
of the Linux edition, not a dummy: Dyski is GNOME Disks, Sieć is the
NetworkManager connection editor, Bezpieczeństwo is the Gufw
firewall, Snake is `nsnake`, Szachy is XBoard with GNU Chess,
Zadania is LXTask, Urządzenia is HardInfo, Archiwa is
Xarchiver, Atom (discontinued) is replaced by the Geany code editor,
Programy is Synaptic, msedit is replaced by `micro`, Zegar is
GNOME Clocks, GOM Audio is Audacious, Rufus is replaced by
GNOME Multi-Writer (writing an ISO to USB), Dźwięk is
pavucontrol, and Midnight Commander, nano, Remmina and PuTTY
are the same programs from Debian; the equivalent is honestly
named in the `Comment` field of every `.desktop` file — these are
Debian programs, not native ROBIN kernel applications.
Gemini, Grok, Muse, ChatGPT and Proton Mail open
through `armani-webapp` in Brave (amd64/arm64) or Chromium
(armhf/riscv64) at their real addresses. Agents run as the systemd service `armani-agents`
(an agent registry, **self-learning for everything** — 24 domains,
`armani-agents learn raport|agent|train|reward`, domain training
and learning from LLM/optimize/sysinfo/chess/Snake, `optimize` eco —
a RAM/load/disk audit and safe tweaks such as `vm.swappiness=10`
from the overlay `etc/sysctl.d/99-armanios-eco.conf`, daemon training
only when the load is lower than the number of CPUs; audit; the `agents` account
with limited sudo for apt-get/aptitude/systemctl), the command
`armani-agents list|learn raport|train|llm list|status|pull|chat|chess|snake|optimize|audit|sysinfo`.
**Agents' LLM models (8.0):** the **Ollama** runtime (the systemd service
`ollama`, the official tarball in the amd64/arm64 ISO) runs full
open weights locally — `llama`→`llama3.2:3b`, `mistral`→
`mistral:7b`, `qwen`→`qwen2.5:7b`, `deepseek`→`deepseek-r1:7b`,
`local`/`operator`→`qwen2.5:3b`; the weights are downloaded once by
`armani-agents llm pull [agent|all]` (several GB per model, to
`/var/lib/armani-agents/ollama-models`, we do not pack them into the ISO),
conversation: `armani-agents llm chat <agent> <prompt>`. The closed
models — `claude`, `gemini`, `grok`, `codex` — work through
their APIs (Anthropic / Google / xAI / OpenAI) with the user's key
in an environment variable (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`,
`XAI_API_KEY`, `OPENAI_API_KEY`); their weights are not in the ISO or the
kernel, because they are closed. Model names and API addresses are changed by
`/etc/armani-agents/llm.json`. On armhf/riscv64 there is no Ollama
binary — there agents work only through APIs. The ROBIN kernel
holds the `agentos llm` registry and does not load LLM weights. ISO building:
`linux/build-iso.sh <amd64|arm64|armhf|riscv64>` (a foreign
architecture through debootstrap --foreign + qemu-user-static;
`arch/amd64/build-iso.sh` is a compatibility wrapper), the shared overlay:
`linux/overlay/`, instructions: [docs/INSTALACJA-PLATFORMY.md](docs/INSTALACJA-PLATFORMY.md)
and [docs/INSTALACJA-AMD64.md](docs/INSTALACJA-AMD64.md).
In the root of every ISO lie `release-notes.md` (source:
`linux/release-notes.md`, a copy also in the installed system
in `/usr/share/doc/armanios/release-notes.md`) and `iso.sha256`
with the SHA256 sums of the live payload (`live/filesystem.squashfs`,
the kernel, initrd, the note; verification from a mounted image:
`sha256sum -c iso.sha256`). The sum of the whole ISO file cannot be
inside the same ISO, so the build writes it next to the image
in `ArmaniOS_<arch>.iso.sha256` (a copy of `iso.sha256`) and appends it
to the external copy of `release-notes.md` meant for the release.
Honestly: this is Debian with an ArmaniOS overlay, not the ROBIN kernel on
real hardware; the image has no Secure Boot signature (on some
laptops it has to be disabled), the live account is `armani`/`armani`
(change it after installation), the Linux edition's agents are a local registry +
self-learning for everything (24 domains) + audit + LLM models (Ollama locally after `llm pull`, APIs with a key), and the
armhf/riscv64 images were not tested on a physical SBC. The amd64 image
was booted in QEMU to an LXDE session (LightDM autologin, `lxsession`,
`openbox`, `lxpanel` work, `systemctl is-system-running`
returns `running`); a Calamares installation on a real laptop
still requires confirmation on hardware. The ISO build enforces
`umask 022` and normalizes rootfs/overlay permissions — a host
with umask 0007 and a setgid directory gave `/etc`, `/usr`, `/var`
as 2770, through which dbus/LightDM/the session crashed and live ended
on tty1.

## Project rules

- **One ROBIN kernel, updated in place.** The version grows
  by 0.1 per stage; there are never two kernels at once.
- **Newest-wins, no duplication.** One device has one active
  driver, a package one version; an older or equal version is
  rejected as a duplicate.
- **Every program has `-help` and a `man` page.** This is guarded by
  `tools/check_help.py` (currently 263 programs in `/bin`, 277 man
  pages; the check also covers getit package commands and the
  desktop icon ↔ `.desktop` files pair).
- **The GUI corresponds to real commands**, not mockups. Windows have
  a yellow-green theme, selection fields in GUI programs are
  dropdown menus, and actions are performed by clickable
  `+`, `-` and `Wykonaj` buttons.
- **Desktop icons only for GUI applications.** Terminal tools
  (usb-modeswitch, macchanger, adb, the VirusTotal CLI, SELinux
  tools) have no desktop icons.
- **Control and consent.** Agent management, system installation,
  writing a USB medium and sending anything outside require a human;
  agents act through roles, permissions, SELinux and audit.
- **Honest about limitations** — what is not there, the system says outright
  (see the last section).
- **`README.md` always from scratch as a whole**, and **`CHANGELOG.md`
  after every commit** — an entry at the top of the file, from the beginning of the repo.
- Tests in QEMU before a commit: booting three architectures
  (`make test-qemu`) and x86_64 kernel features
  (`make test-interrupts test-boot-memory test-usermode
  test-browser test-appclass test-languages test-media test-full
  test-security test-crosslib test-gcloud test-gui
  test-gitrepo test-agents-access test-agentos test-platforms`);
  local commits, Armani does the push from Termux.

## Architectures, building and running

| Architecture | QEMU machine | Notes |
|---|---|---|
| x86_64 / AMD64 | Multiboot / HOOD BIOS / HOOD UEFI | 1024×768 framebuffer, PS/2, ATA, PCI, AC97 |
| ARM (32-bit) | `virt`, Cortex-A15, PL011 | text desktop, virtio |
| ARM64 | `virt`, Cortex-A57, PL011 | text desktop, virtio |
| riscv64 | — (Linux edition, UEFI/U-Boot) | ROBIN kernel without a port, planned |
| i386 | HOOD BIOS stage1/2 | legacy, the kernel requires x86_64 |

Minimum requirements (QEMU): an x86_64/AMD64, ARM or ARM64 processor,
about 64 MB of RAM, a disk/USB stick of about 64 MB, BIOS or UEFI for x86_64,
1024×768 graphics for the desktop, e1000 or virtio-net networking.

Building (clang + ld.lld; on Debian/Ubuntu among others
`clang lld llvm make python3 gcc libc6-dev` — gcc is required,
because clang calls it as the linker; live images require mtools
and xorriso):

```sh
make            # x86_64 + ARM + ARM64 kernel
make images     # live images: build/armanios-live.img and .iso
make test-qemu  # boot in QEMU x86_64/ARM/ARM64 + uname -m
make test-interrupts   # IDT, ring 3 process UD2, TSC/PIT, INT 21h DOS
make test-boot-memory  # BIOS boot (E820) + UEFI (GetMemoryMap) + allocator
make test-usermode     # ring 3/ELF/syscall, accounts/sudo, SELinux, agents
make test-browser      # HTML/CSS/JS ring 3 engine + Brave engine-test
make test-media        # VLC/GOM codecs + M3U playlists
make test-full         # full program functionality (appclass full/ensure)
make test-security     # kernel security: W^X/CSPRNG/integrity/lockdown
make test-crosslib     # cross-language libraries: ABI + language FFI bridge
make browser-runtime   # the browser runtime alone (ring 3 ELF)
make X86_64_CFLAGS=-DUSERMODE_SELFTEST   # ELF probe built into the kernel
python3 tools/check_help.py   # -help/man + registry links
```

Running in QEMU (exiting the serial console: Ctrl+A, x):

```sh
make run-x86_64     # the kernel directly (-kernel)
make run-arm
make run-arm64
make run-bios       # the live image through HOOD BIOS
make run-uefi       # the live image through HOOD UEFI (OVMF)
make run-live       # live ISO (El Torito BIOS)
make run-live-uefi  # live ISO (El Torito UEFI)
```

GitLab CI (`.gitlab-ci.yml`, the `debian:bookworm-slim` image)
installs `clang lld llvm make python3 gcc libc6-dev
qemu-system-x86 qemu-system-arm mtools xorriso ovmf`, runs
`check_help` and `check_full`, and then with one command
`make QEMU_TIMEOUT=120 FEATURE_TIMEOUT=180
test-qemu test-interrupts test-usermode
test-browser test-appclass test-languages test-media test-full
test-security test-crosslib test-gcloud test-gui test-gitrepo
test-agents-access test-agentos test-platforms`
(booting three architectures, x86_64 kernel features and the browser
engine). The version patterns in the QEMU tests
(`gcloud`/`repo`/`git version`) are independent of the kernel
release number, because those programs report `KERNEL_VERSION`
— bumping the ROBIN version no longer breaks the CI tests. Booting the live image through BIOS and UEFI/OVMF
(`make BOOT_TIMEOUT=180 test-boot-memory`) is a separate
`allow_failure` job: on the GitLab runner QEMU does not boot the disk
image through BIOS (a 0 B serial transcript, a timeout without the armash
prompt), even though the `-kernel` tests pass and locally
`boot-memory` passes for BIOS and UEFI — so the job reports the
result but does not block the pipeline. The GitLab runner works in QEMU
TCG without KVM, so boot timeouts are longer than locally, and the
`boot-memory` test is resilient to a slow start: it sends Enter every 3 s
to bypass the 5-second HOOD BIOS menu, boots the disk image
in snapshot mode (without a file lock and image mutation), after
a timeout it also tries the ISO through CD-ROM (El Torito) and on
an error it shows the SeaBIOS firmware log from debugcon (port 0x402)
and the serial transcript size and the QEMU exit code. The kernel sector count in HOOD stage2 is
patched after the unique `HOODKSEC` marker and verified
when building the images (`tools/make_images.py`), independently of
the section layout of Debian's older linker. Zeroing automatic
variables (`-ftrivial-auto-var-init=zero`) is enabled by the Makefile
conditionally: a probe compiles a test file and on Debian's older clang
adds the required
`-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`,
and a compiler without flag support does not get it at all — thanks to
this the build passes both on a new clang/gcc and in GitLab CI.
Debian's older clang
emits `__aeabi_*` runtime calls for ARM32; the kernel has its own
implementations in `arch/arm/aeabi.c` (RTABI division returns the quotient
and remainder in registers — C cores plus naked assembler
wrappers), so compiler-rt or libgcc are not needed.

## Startup and shutdown: HOOD, logo, voice and owl

**HOOD** is a GRUB-style boot program (BIOS and UEFI): an
ArmaniOS Live menu / disk information / shutdown, arrows and digits
+ Enter, `e` edits the arguments, a 5 s timeout starts Live.
In the shell: `hood`, `hood list`, `hood entries`.

The loading screen shows the **ArmaniOS logo** (a white gothic monogram
in a spiked shield on a black background, identical to Armani's artwork,
a 1-bit bitmap drawn by the kernel; static). The same logo is
on the taskbar **instead of a START button** — a click or `menu`/`start`
opens the application menu.

**Startup sound:** a local build with the asset
`private/startup_voice.h` plays Armani's voice at startup
(in the background, without blocking the boot); without the asset the system builds normally
and reports its absence. Control:
`startup-sound on|off|play|stop|status`; regeneration:
`python3 tools/make_startup_voice.py <plik-audio>`.

**Owl at shutdown (6.5):** before `halt`, `shutdown` and `reboot`
the kernel plays a synthesized "hu-hu" hoot (392 and 349 Hz,
0.9 s, 48 kHz stereo through AC97 DMA) and waits for the DMA to end
(a 3 s timeout) before stopping the CPU or resetting the machine.
Control: `shutdown-sound on|off|play|stop|status`, enabled by
default; `sound mute` and volume 0 mute it; the setting is persistent
on JRK after installation. On ARM/ARM64 there is no AC97 — the command works
but reports the missing device and plays nothing.

## x86_64 userspace: memory, IDT, ring 3 and ELF (6.6, I/O 6.7)

**Memory map and page allocator:** HOOD passes the kernel
bootinfo v2 with a physical memory map — BIOS through INT 15h E820,
UEFI through GetMemoryMap (conversion of descriptors into
usable/reserved/ACPI/NVS regions); with QEMU `-kernel` the kernel parses
the Multiboot mmap. On this map works a bitmap page allocator
of 4 KiB below 4 GiB (the first MiB, the kernel with BSS and bootinfo
reserved; allocations for tables/processes below 1 GiB, because
the kernel addresses them identically). Report: `usermode memory`,
`hood`, `/proc/meminfo` (`MemTotal`/`MemFree` from the allocator).

**IDT, GDT/TSS and ring 3:** the IDT handles CPU exceptions 0–31
(the handler prints the vector, error code and RIP; a kernel exception
stops the CPU) and the `int 0x80` DPL3 syscall gate. The legacy PIC
is remapped to vectors 32–47 (the timer IRQ0 no longer hits
a double fault) and masked — input still works by polling,
the IRQ stubs only do EOI. The GDT has user code/data descriptors
and a TSS with the kernel stack; entry to ring 3 through `iretq`,
return through the `exit` syscall or a process exception.

**ELF64 loader and syscall ABI:** `usermode run [plik.elf]`
(alias `elf`) loads a static ELF64 `ET_EXEC` x86_64 from JRK
or the built-in probe: `PT_LOAD` segments mapped into a separate
process address space (its own PML4/PDPT/PD/PT, user
pages, W^X/NX according to segment flags, an RW/NX 64 KiB stack), the kernel
identically mapped as supervisor. The `int 0x80` syscall:
`read=0` (fd 0, the kernel input buffer, validation of the mapping
and page writability), `write=1` (fd 1/2, to the console or
captured into a kernel buffer — the process I/O channel from 6.7,
SMAP-aware copying through `stac`/`clac` when the CPU has SMAP)
and `exit=60`; other numbers return `-ENOSYS`. A ring 3 exception (e.g. UD2 #6,
page fault #14) ends the process and returns to the kernel instead of
stopping the system. `usermode test` runs the
write/exit=42 probe and the UD2 probe; the variant
`make X86_64_CFLAGS=-DUSERMODE_SELFTEST` embeds the ELF probe
generated by `tools/make_usermode_probe.py`
(`build/usermode_probe.h`, the `X86_64_PROBE_DEP` dependency)
and performs the test at boot. An agent runs an ELF only
with the `kod` permission; start/end/exception go to the audit.
Limitations: one process at a time, no scheduler, VFS loader,
PIE/dynamic linking or full syscall ABI; GUI applications are still
in the kernel (exception: the browser engine, below). ARM/ARM64
report the lack of ring 3/ELF outright.

## HTML/CSS/JavaScript browser engine (6.7)

**Userspace runtime:** on x86_64 the document is rendered by a separate
ring 3 process — a static ELF64 from `user/browser_runtime.c` and the engine
`kernel/browser_engine.c`, built by the Makefile
(`build/browser_runtime.elf`), embedded in the kernel as a byte
header and run by the ELF64 loader. The document goes to the process
through the `read=0` syscall, and the render protocol (`@title`/`@meta`/
`@console`/`@link`/`@button` and styled lines) comes back through
`write=1` to a kernel buffer. On ARM/ARM64 the same engine works
in the kernel as an explicit fallback (no x86_64 ring 3/ELF); the mode is
reported by `browser status` and `brave engine status`, and a ring 3 runtime
error switches rendering to the fallback with a message
and an audit entry.

**HTML:** the parser builds a DOM (up to 256 nodes): tags, the
`id`/`class`/`href`/`src`/`style`/`onclick`/`value`/`type` attributes,
entities, comments, void tags, raw `<script>`/`<style>`/
`<title>`. **CSS:** a cascade of tag/`.klasa`/`#id`/
descendant selectors with specificity, inline styles, named/`#rgb`/
`#rrggbb`/`rgb()` colors, background, bold, italics, underline,
alignment, `display:none`, font size. **JavaScript:**
a subset interpreter — variables, functions, `if`/`while`/`for`,
operators and strings (including template literals), `console.log`,
`alert`, `document.getElementById`/`querySelector`, mutations of
`textContent`/`innerHTML`/`className`/`style`/`title`,
`classList`, `setAttribute`, `createElement`/`appendChild`,
`onclick`/`addEventListener`, `setTimeout` (immediate),
`localStorage` in the process RAM. **Layout:** block with wrapping at
68 characters, headings, lists, tables, links, buttons, form
fields, images as placeholders with `alt`.

**Brave on the engine:** HTTP/HTTPS/Tor pages, `file:///mnt/jrk/
<plik.html>` and `brave://engine-test` are rendered to a DOM;
the GUI window draws lines with CSS colors, bold, alignment
and heading sizes. Commands: `brave engine status|test`,
`brave dom`, `brave links`, `brave click <n>` (a link, relative
addresses resolved), `brave button <n>` (onclick),
`brave console`, `brave js <kod>`; in the terminal `browser`/`silnik
status|test|render <plik.html>|dom|links|buttons|console`
(no desktop icon). Agent: navigation and clicking a link require
the `siec` permission, and `browser test|render`, `brave js|button|
engine test` the `kod` permission (lockdown blocks it). The
`libbrowser` library, the `armanios.browser` agent domain.
Honestly: no JIT, modules, `fetch`/XHR, canvas, images/video
or downloading external resources (external scripts are counted
in the statistics, not downloaded); a document up to 16 KiB of source,
an inline script up to 1.5 KiB.

![Brave with the HTML/CSS/JS engine](docs/brave-engine.png)

## Application classification, languages, full functionality, cross-language libraries, Google Cloud CLI, git-repo, git and AgentOS (6.8, 7.0, 7.1, 7.2, 7.4, 7.5, 7.6, 7.7)

**Kernel/userspace/hybrid classification** (`appclass`,
alias `klasyfikacja`): hardware, drivers,
memory, filesystems, the network stack, security and privileged
services stay in the kernel. Applications, games, editors, multimedia, clients,
tools and language runtimes are **userspace** — the logic works
in a ring 3 process (`user/app_runtime.c` + `kernel/app_engine.c`,
like the browser engine; ARM/ARM64: an explicit kernel fallback).
GUIs with privileged operations (Brave, Dyski, the installer,
Rufus, the task manager, agents, getit) are a **hybrid**: the compositor
and services in the kernel, the application logic in userspace, operations
through sudo/permissions/SELinux/audit. Commands:
`appclass list|kernel|userspace|hybryda|show <app>|run <app>|deps <app>|full [app]|ensure <app|all> [online]|verify|test`;
the kernel class cannot be run as a userspace application.

**Classification during installation:** every getit,
`.deb`, `.exe` and pip installation and the system installer's summary
classifies the program right away (a driver/firmware/kernel only
as a kernel service with sudo and audit; a daemon as a hybrid;
an application/package/module userspace by default), prints the class
and reason and appends the manifest `/mnt/jrk/appclass.txt`.

**Full program functionality (7.0):** the classification registry
covers **all 263 `/bin` programs** and getit package
commands and aliases — 277 entries in total (kernel 54,
userspace 156, hybrid 67). Every program has defined
**dependencies**: system libraries from the `libs` registry
(32 libraries, e.g. Brave: `libbrowser libnet libssl`,
VLC/GOM: `libavcodec libavformat libaudio`, SELinux:
`libselinux`) and required getit/pip packages (languages:
`rust/kotlin/ruby/nodejs/openjdk/html5`, HTML/Brave:
`html5lib/dukpy/beautifulsoup4`, Python: all pip modules,
GIMP: `pillow/matplotlib`, games: `pygame`, AI/Proton clients:
`requests/cryptography`). Commands: `appclass deps <app>`
(the required libraries and packages), `appclass full [app]` (audit:
class, `/bin`, `-help`/`man`, libraries, packages, runtime),
`appclass ensure <app|all> [online]` (fetches the missing getit/pip
packages; `online` first downloads the APT indexes through
`getit update` HTTP/HTTPS; an agent requires the `getit` permission)
and `appclass verify` (a whole audit + the application runtime).
On the host this is guarded by `tools/check_full.py` (also in CI):
every `/bin`, getit command and help entry classified,
dependency tokens exist in the registries. Honestly: the libraries
are built into the kernel, getit/pip packages activate in RAM/JRK,
and the system does not download `.deb` contents from a remote repo
(compressed, a foreign architecture) — `ensure online` downloads
indexes, not binaries; AMD firmware (`amd-microcode`,
`amdgpu-firmware`) is deliberately outside `ensure`, detection is done by
`amd-info`/`amd-gpu`.

**Userspace programming languages** (`languages`/`jezyki`):
**Rust** (`rustc`, `cargo`, `.rs`), **Kotlin** (`kotlin`,
`kotlinc`, `.kt/.kts`), **Ruby** (`ruby`, `.rb`),
**JavaScript** (`javascript`, `js`, `.js`), **Java** (`java`,
`javac`, `.java`), **Node.js** (`node`, `nodejs`, `.js/.mjs/.cjs`)
and **HTML** (`html`, `.html/.htm`, rendering in Brave). Each has
`--version|status|sample|test|-e <kod>|<plik z JRK>`, syntax
in the Atom/nano/msedit editors and getit packages
(`rust`, `kotlin`, `ruby`, `nodejs`, `openjdk`, `html5`)
and pip (`html5lib`, `dukpy`). Language subsets are executed by the Brave
JS engine in ring 3; HTML/CSS/JS is rendered by Brave
(`brave file:///mnt/jrk/<plik.html>`). Honestly: these are not full
rustc/JVM/CRuby/V8 and there is no downloading of crates/gems/npm/Maven.

**Cross-language libraries (7.1, `crosslib`/`xlib`,
`libcross`):** one canonical system library ABI —
`sha256`, `md5`, `sha1`, `base64_encode/decode`, `crc32`,
`json_get`, `json_valid`, `xml_text`, `kv_set`, `kv_get`,
`sqrt1000`, `random_hex` (the kernel CSPRNG), `version`, `upper`
— available from every language of the system with the same set of
functions and the same result: C
(`crosslib_call("sha256", "abc", 0, out, sizeof(out))`),
Python (`armanios.sha256("abc")`,
`armanios.crosslib("crc32", "123456789")`), Rust
(`armanios::sha256("abc")`), Kotlin/Ruby/Java
(`ArmaniOS.sha256("abc")`), JavaScript
(`armanios.sha256("abc")`), Node.js
(`require("armanios").sha256("abc")`) and HTML
(`{{crosslib:sha256:abc}}` substituted at render time
in Brave). Commands: `crosslib list|langs|show <fn>|call <fn>
[arg...]|bindings <język>|test`; samples of every language
(`rustc sample`, `kotlin sample`, …) also print
`sha256=ba7816bf…` from this ABI, and the `armanios.crosslib` agent
domain works through permissions and audit
(call/test requires the `kod` permission). Honestly about the mechanics:
userspace languages are subsets executed by the Brave engine
in ring 3, so a crosslib call with a string literal is
resolved by the kernel FFI bridge at transpilation and inserts the
result literal; the program's pure logic still works in ring 3.
Python and C call the same ABI directly. This is not
dynamic linking of `.so`/`.dll` or full upstream
language runtimes.


**Google Cloud CLI (7.2, `gcloud`/`gsutil`/`bq`, `libgcloud`,
the getit package `google-cloud-cli`, userspace classification,
no desktop icon):** `gcloud version|info|status`,
configuration `gcloud config list|set project|account|
compute/region|compute/zone <wartość>|get-value|unset`
(written to JRK `/mnt/jrk/gcloud.cfg`, the `europe-central2` region
by default), authentication with an OAuth2 token
`gcloud auth list|login|set-access-token <token>|
print-access-token|revoke` (the token only in RAM, masked
in reports, never to disk or the audit; agent: the `security`
permission), real Google API calls over HTTPS
(TLS 1.3, a CA store, the `Authorization: Bearer` header):
`gcloud projects list|describe [id]`,
`gcloud compute instances list`, `gcloud storage ls`,
`gcloud iam service-accounts list`, `gcloud services list`,
`gsutil ls` (buckets) and `bq ls` (BigQuery datasets) and
`gcloud components list|test`; the `armanios.gcloud` agent
domain.

**Agents' SSH keys to the cloud (7.4):**
`gcloud compute ssh-keys list|status|upload [agent|all]`
(alias `gcloud compute os-login ssh-keys add [agent|all]`
and `gcloud ssh-keys upload`) loads agents' **public**
Ed25519 keys into the Google Cloud OS Login API
(`POST oslogin.googleapis.com/v1/users/<konto>:
importSshPublicKey?projectId=<projekt>`, a Bearer token).
It takes the account from `gcloud config set account <e-mail>`,
the project from `gcloud config set project <id>`, the token
from `gcloud auth set-access-token <token>`; without an account,
project or token the command prepares the keys and says
outright what is missing — it does not fake sending. Private keys
(seeds) never leave ArmaniOS, the state of a successful upload
(name/fingerprint/project/account) is written to JRK
`/mnt/jrk/gcloud-ssh.cfg`, the upload is audited,
and an agent performing the upload requires the `gcloud` permission.
After loading, the keys work on Compute instances
with OS Login enabled for that account. Honestly: this is not the full upstream Google
Cloud SDK — no interactive OAuth login
in a browser (the user provides the token, e.g.
from `gcloud auth print-access-token` on a logged-in
computer), no binary components (kubectl separately)
and most command groups; in the QEMU sandbox outbound traffic
may be blocked and then the command reports a transport error.

**git-repo (7.5, `repo`/`git-repo`, `libgitrepo`, the getit package
`git-repo`, userspace classification, no desktop icon):**
Google's `repo` tool for managing multiple repositories
git with an XML manifest (like Android): `repo init -u
<url-manifestu.xml> [-b gałąź] [-m plik.xml]` saves the
configuration in `/mnt/jrk/.repo/config`, `repo sync [projekt]
[-jN]` downloads manifest.xml over HTTP/HTTPS, parses
`remote`/`default`/`project`, saves the project list
in `.repo/projects.txt` and project markers in `.repo/`,
`repo list|forall|status|manifest` shows projects with remote
addresses and revisions, `repo manifest import <plik.xml>` imports
a manifest from JRK, `repo sample` saves a sample offline
manifest (ArmaniOS and dyskretny-komunikator from Armani's GitHub),
`repo test` is a parser self-test; agent domain
`armanios.gitrepo` (init/sync requires the `git` permission).
State is kept in RAM and on JRK when mounted. Honestly:
this is not the full upstream git-repo — ArmaniOS does not yet have
the git protocol (clone/fetch/push of pack objects), so sync
prepares the `.repo` structure and the project list, but does not
clone repository contents; a manifest from a git repository
(e.g. `android.googlesource.com/platform/manifest`) must be
given as a direct URL of an `.xml` file or imported from JRK.

**git (7.6, `git`, `libgit`, getit package `git`, userspace
classification, no desktop icon):** a local repository on JRK
`/mnt/jrk/.git` (HEAD/config/index/log/branches):
`git init|status|add <plik>|commit -m <tekst>|log|branch
[nazwa]|checkout [-b] <gałąź>|config user.name/user.email|
remote add origin <url>|show|diff|test|version`. A commit hash
is the SHA-256 of the parent, branch, message and index contents
(a commit chain like in git, ArmaniOS `.git` format).
Agent domain `armanios.git`; reads (status/log/branch/
show/diff) require the `odczyt` permission, writes the
`git` permission. Honestly: no git network protocol
(clone/fetch/push of pack objects), merge/rebase or upstream
object-format compatibility; `remote origin` is saved
in config, but push/pull do not send data — `repo sync`
(XML manifest) is for multiple repositories.

## Desktop and GUI applications

An LXDE/Openbox-style desktop drawn by the kernel (1024×768
framebuffer on x86_64, text on serial and ARM/ARM64), icons
in AOSP Material style, wallpaper with a white eel on a dark-green
background (`wallpaper status|set|off`, alias `tapeta`). On the desktop only
application icons (32 icons = 32 `.desktop` files); programs are
hidden in `/bin` and `/usr/bin`. Icon auto-arrangement, desktop
menu, resource monitor on the right, auto-hiding taskbar
(logo instead of START, only running programs, on the right a speaker
and `[Dzwiek: ..%]`, active link icon `[LAN]`/`[Wi-Fi]`/
`[Modem USB]`, keyboard layout, date and time), windows
with minimize/maximize/close, PS/2 mouse and keyboard.

Applications: Terminal, Dyski (Disk Director), Sieć, Agenci AI,
Bezpieczeństwo, Pliki, Snake, Szachy, Brave, Zadania, Urządzenia,
Zainstaluj ArmaniOS, Midnight Commander, Archiwa, Atom, Programy,
nano, msedit, Zegar, Ustawienia, Remmina, PuTTY, Gemini, Grok,
Muse, ChatGPT, Proton Mail, GIMP, VLC, GOM Audio, Rufus and Dźwięk.

Every GUI window has a **yellow-green theme**: yellow window background and selection
field, green title bar, green frames and green-yellow
buttons. This also applies to special windows (Brave, Atom,
Dyski, Programy, Szachy, GIMP, VLC, GOM, Rufus and Agenci),
the terminal, resource monitor, taskbar and start menu.
At the bottom of every application window there is a control bar: a **selection
field as a dropdown menu** with options and checkboxes and
**clickable `+`, `-` and `Wykonaj` buttons** (add/remove,
enable/disable depending on the program; `Wykonaj` applies the selected
value from the menu). Mouse clicks work on the selection field, options
of the expanded menu and all three buttons. The selection and buttons
execute real program commands; text equivalents:
`gui dropdown|choose <wartosc>|plus|minus|action|status|theme`,
`<aplikacja> gui ...` and `gui <aplikacja> ...`. The AI Agents
panel has a richer layout: agent list, filter/permissions/type/role
dropdowns, `+ Dodaj` / `- Usun` buttons
and the SSH fingerprint of the selected agent. Screenshot with an open menu:
[docs/gui-zolty-zielony.png](docs/gui-zolty-zielony.png).

**Brave** has the look and features of real Brave: tabs (up to 8),
address bar, Shields/Rewards/VPN, bookmarks, history, downloads
to JRK, settings, private mode, the `brave://welcome` page
("Privacy. By Default."). Home page by default
`https://pl.xhamster.com` (`brave home`, `brave homepage
[adres|reset]`); after installation the homepage, settings and bookmarks
are persistent on JRK. Pages are rendered by the HTML/CSS/JavaScript engine
(6.7, section above): `brave brave://engine-test` shows the DOM,
CSS colors and JS mutations; Rewards without a BAT wallet, VPN without
WireGuard (enabling = Tor transport). Screenshot of the home page
from QEMU: [docs/brave-homepage.png](docs/brave-homepage.png).
In the sandbox test environment DNS returns 198.18.x.x addresses
and a direct TCP/TLS connection does not go outside,
so Brave honestly shows `HTTP 0` and no content instead of
pretending a page loaded; the address and Brave window are in the screenshot.

**Dyski (Disk Director)** in Acronis style: operations toolbar, partition
bar, operation plan and Apply/Undo. The live disk `/dev/sda`
is always protected (simulation), real MBR edits only on the target
disk `/dev/sdb`, verified by reading back; move without copying
data, GPT read-only.

## Shell, users and files

**armash** — the default bash-like shell: prompt
`armani@armanios:~$`, variables, aliases (including `apt=getit`), history,
pipes, redirections to JRK, `;`/`&&`/`||`, `.sh` scripts as
programs. Accounts `root` and `armani` (live passwords `root`/`armani`),
`su`/`sudo`, `passwd`, `useradd`/`userdel`; after installation accounts
and passwords are persistent. BusyBox: `ls cat echo cp mv rm mkdir ps kill grep
sed awk sh`.

Virtual tree: `/bin`, `/usr/bin`, `/usr/share/applications`,
`/usr/share/man/man1`, `/etc`, `/home/armani`, `/root`, `/var/log`,
`/proc`, `/dev`, `/opt`. Filesystem detection by signatures
(FAT, exFAT, NTFS, ext2/3/4, ISO9660, UDF, HFS+, APFS, btrfs, XFS,
F2FS, squashfs, JRK); foreign filesystems only detection and metadata.

**JRK** — the default ArmaniOS filesystem (DOS + Unix): 512 B blocks,
`JRK1` superblock, 64 inodes, Unix mode/uid/gid/mtime, DOS attributes,
long names + 8.3 aliases, one directory level. In live, a 256 KiB
ramdisk in `/mnt/jrk`; after installation a disk partition written
write-through. Configuration in `system.cfg`/`agenci.cfg`
(`persist status|save|load|sync`). JRK data encrypted at rest
with ChaCha20 (per-file nonce, key from a password via SHA-256 KDF);
`crypto status|lock|unlock|passwd`.

## Packages and programs

**getit/apt:** `update|list|search|show|install|remove|upgrade|
sources|drivers|gui`, dependencies, newest-wins. Network APT sources
are wired in (6.3): `apt update` downloads over HTTP/HTTPS the
`InRelease`/`Release` and `Packages` indexes (by default Kali `kali-rolling`,
old sources preserved; adding: `sudo getit sources add`),
parses them into a RAM index (max 96 entries), cache on JRK. The system
does not download `.deb` contents from a remote repo — a package only from the index
can be listed/searched/previewed. The **Programy** GUI lists getit
and pip with statuses. **pip** for native Python (requests, numpy,
pandas, flask, pygame, pillow, matplotlib, bs4, cryptography,
pyserial, html5lib, dukpy). getit language packages: `rust`,
`kotlin`, `ruby`, `nodejs`, `openjdk`, `html5`. Every
getit/.deb/.exe/pip installation is immediately classified
kernel/userspace/hybrid (JRK manifest). `.deb` installers
(uncompressed) and `.exe` (PE/COFF),
a minimal Win32/DOS layer (not Wine or DOSBox).

**Python:** a native subset in the kernel (REPL, `python -c`, JRK
scripts, math/random/time/os/sys/json/string and `armanios` libraries).
**Cython** (`cython`, alias `c2py`) translates a C subset to Python;
outside the subset it leaves a TODO comment. **Libraries:** 32 in the
`libs` registry (libc, libm, libcrypto, libz, libjson, libxml, libsqlite,
libpng/libjpeg, libnet, libssl, libtor, libusb, libaudio, libgui,
libavcodec/libavformat, libamd*, libselinux 3.12, libbrowser,
libappclass, liblanguages, libagent, libagentos).
**VirusTotal CLI** (`vt`) analyzes samples offline; submission requires
human consent for a specific sample and does not happen automatically.

## AI agents as administrators

Agents are ultimately administrators, but agent management is
human-only (root). Roles `agent-admin`, `agent-operator`,
`agent-obserwator`; per-agent permissions: `odczyt`, `getit`,
`siec`, `dyski`, `power`, `secur`, `kod`, `biblioteki`, `git`,
`gcloud`, `jezyki`, `programy` (agent management `agenci`
human/root only). **Agent access (7.6, `agents access
[nazwa]`)**: agents can use **git and git-repo** (writes:
`git` permission), **gcloud/gsutil/bq** (auth, config set,
SSH keys for OS Login: `gcloud` permission), **every
programming language** — Python, Cython, Rust, Kotlin, Ruby,
JavaScript, Java, Node.js, HTML and crosslib (code execution:
`jezyki` permission), **libraries** (`libs add/remove`:
`biblioteki`, reading and crosslib for every agent
with the permission) and **all ArmaniOS programs**
(commands other than pure reads and special permissions:
`programy` permission). Default roles: `agent-admin`
and `agent-operator` have git/gcloud/jezyki/biblioteki/programy,
`agent-obserwator` reading and all programs without git/gcloud
writes and language code execution. Every execution by an
agent (also nested from Python/C/armash libraries) passes
the permission gate and goes to the audit (`agents log`); lockdown
blocks code, libraries, languages and git. Agent library
domains include `armanios.git`, `armanios.gitrepo`,
`armanios.gcloud`, `armanios.languages`, `armanios.crosslib`,
`armanios.libs`, `armanios.programs`,
`armanios.agentos`, `armanios.learn`, `armanios.chess`. Protocol
`@agent <komenda>` / `@agent:<nazwa> <komenda>`, replies
`@agent-ok`/`@agent-denied`, validation, rate limit, audit.

Built-in: `local`, `biblioteczny`, `python`, `serial` (disabled by
default), `dostawca`, `administrator`, `obserwator`,
`instalacyjny` and `network` and `script`. Providers: OpenAI,
Anthropic Claude, Google Gemini, Meta AI, xAI Grok, Mistral,
DeepSeek, Qwen, Ollama, LM Studio, custom endpoint; API key only
in RAM. The `network` agent has real HTTP/HTTPS POST transport to
the provider (`agents ask`, `agents network status|probe|ask`).

**Every agent has its own Ed25519 SSH key pair** (6.2): public
key and fingerprint in OpenSSH format
(`agents ssh list|show|pubkey|authorized|test`,
`sudo agents ssh regen`). The private seed is never printed;
in live only RAM, after installation in `agenci.cfg` wrapped with ChaCha20.
Regeneration human/sudo only, lockdown blocks it.

**AgentOS — an agent-managed system (7.7–8.5, `agentos`,
alias `agentctl`, hybrid, `libagentos` library, getit package
`agentos`):** default mode `agent-managed` (also
`manual` and `supervised`; mode change human/root only:
`sudo agentos mode ...`). The system has **24 self-learning
and queue domains** — health, security, agents, languages,
libraries, cloud, git, chess, Snake, resources, network, files,
disks, packages, GUI, multimedia, browser, communication,
coding, data, devices, virtualization, LLM and system
(`agentos goals|queue|plan`).
`agentos tick`/`run [n]` picks an enabled agent with read access
and a goal, and execution goes through `agent_api_run`, so per-agent
permissions, SELinux and audit (`agents log`) apply; an agent
can only tick itself and needs the `programy` permission,
AgentOS reads require `odczyt`, lockdown stops ticking.
The human/root keeps a veto: AgentOS mode, learning reset,
agent and permission management, SSH key regeneration,
system installation, USB writing, power, destructive operations
and sending anything outside (`agentos policy`).

**Improving with as few resources as possible (7.9):**
`agentos optimize [n]` (aliases `ulepsz`/`eco`/`zasoby`) —
every enabled agent tries a cheap audit (`monitor`, `info`,
`uptime`, `agents access`, `security status`) through
`agent_api_run`, cost measured in result bytes, success teaches
the profile in each audit's domain. Eco mode is on by default:
learning is saved to JRK once per series of ticks/optimize/snake
instead of every tick (saved-writes counter in
`agentos status`), the tick result buffer is 512 B, games have fixed
buffers and step limits without allocation. In the Linux edition the same
goal is served by Conky every 2 s, eco sysctls and an agent daemon playing
only under low load. Honestly: optimize does not rewrite
system code — it applies and measures savings and audits the state.

**Agent Snake (7.9):** `agentos snake turniej [max]` —
every enabled agent plays alone on a 24×14 board (BFS to food
avoiding the body and flood-fill when there is no path; every third agent
by name hash plays greedily Manhattan, so styles and results
differ), `agentos snake <agent> [max]` one game, `snake auto
[agent] [max]` and `snake test` outside AgentOS; score, length,
steps and best score go to the agent profile (RAM),
the reward feeds the Snake domain (score ≥100: +1, >0: 0, 0: −1). The human still plays
regular `snake` (WASD/arrows).

**Full LLM models for agents (8.0):** `agentos llm` prints
the agent→model assignment: open weights (Llama 3.2 3B, Mistral 7B,
Qwen2.5 3B/7B, DeepSeek-R1 7B) locally via Ollama in the Linux
edition (`armani-agents llm pull|chat`), closed models
(Claude/Gemini/Grok/Codex) only via API with the user's key.
The kernel does not load LLM weights (RAM/QEMU); real inference is
in the Linux/API edition, the registry and status are shared.

**Self-learning of every agent for everything (7.7, 8.1):** every
registry agent has its own profile for **24 domains of the whole
system** (list above), not only chess/Snake. Queue task
selection: **UCB/epsilon-greedy** bandit (untried
domains first, rarity bonus, exploration every fifth
episode); **Q-learning/TD** update after a +1/0/−1 reward
(success/draw or partial result/error), exponential success
average **EMA** and **Elo** ranking. Outside the queue **every command
executed by an agent** (`agents exec`, `agent_api_run`,
Python/C libraries) is classified into a domain and teaches the
profile — including permission denial, lockdown and unknown command
(reward −1); learning/queue control commands do not count
twice, the tasks executed inside them teach. A chess game result
teaches the chess domain (draw: 0), Snake the
snake domain, `optimize` audits their own domains, `agentos llm`
the LLM domain. Commands `agentos learn
status|raport|agent <nazwa>|train [n]|reward <agent>
<dziedzina> ok|remis|fail|reset` (reset human only),
the report shows domain coverage of every agent; saved in RAM
and `/mnt/jrk/agentos-nauka.txt` in format 2 (24 domains,
eco batch every 16 observations/at the end of a series), the old format 1
(eight domains) is migrated on read. In the Linux edition
the same model works in `armani-agents learn
raport|agent|train|reward`: domain profiles in JSON (migration of
old chess weights), UCB training with light, safe
checks of every domain, learning from `llm chat|pull`,
`optimize`, `sysinfo`, chess and Snake; the daemon hourly under
low load trains domains instead of only playing games.
Self-learning does not change permissions: a denial gives a negative reward
and the agent learns from it, but does not get new rights.

**PGP, API keys, repos/internet and a half-year grant (8.2):**
every agent has its own **PGP** identity (`agents pgp
list|show|test`): in the kernel a SHA-256 fingerprint and Ed25519 signature on
its key pair (honestly: without OpenPGP packet encoding),
in the Linux edition real **GnuPG** per agent
(`armani-agents pgp list|show|test`, Ed25519 key + cv25519
encryption subkey, valid 182 days, private only in
`/var/lib/armani-agents/pgp/<agent>` 0700). New permissions
**api**, **pgp** and **internet** (operator/admin by default):
the agent moves around the system and the internet (curl/wget/DNS/TLS/
Brave/API), uses **GitLab/GitHub/git-repo** (git, human
token, agent SSH/PGP keys; in the ISO also `gh`/`glab` when the
package is in Debian) and **gcloud** (token, SSH keys for
OS Login), and uses API keys of programs/applications/services
with a key set by the human (`agents api list|status|
use <serwis>`, `armani-agents api list|use`; services:
github/gitlab/git-repo/gcloud/openai/claude/gemini/grok).
The agent does not create a provider account — that is the human's account, payment and consent;
provider keys never in the repo/ISO/log. The agent generates its own
ArmaniOS API key itself as a user (8.3, below). **Temporary
permissions by default for half a year (182 days)** from granting
(`agents grant list|show`, `armani-agents grant list`): after
the deadline the agent stays with reading/help, the rest is denied
with audit until the human renews (`sudo agents grant <nazwa|all>
pol-roku`, in Linux `armani-agents grant <nazwa|all> pol-roku`);
without RTC/NTP the grant date is unknown and the kernel does not guess,
but a manual `sudo agents grant <nazwa> off` expires the grant
immediately even without a clock (reading still works, writing does not).

**Agent in the kernel and as a user (8.3/8.5):** agents
remain **built into the ROBIN kernel** (registry
`kernel/agents.c`, AgentOS and self-learning in the kernel) and
**at the same time** every agent is a separate system
user with the alias
**`agent-<nazwa>`** (e.g. `agent-local`, `agent-claude`), UID
2000+, with an explicit **agent** type — this is not a human alias and the boundary
does not blur: a human is `root`/`armani` (human type,
`id` shows `typ=czlowiek`), an agent has `typ=agent`, a locked
password, no sudo and shell `/usr/sbin/nologin`, so it does not
log in interactively (`su agent-local`, `passwd agent-local`
and `useradd agent-...` are rejected, the `agent-` prefix is
reserved; in the Linux edition the accounts are hidden in LightDM).
The agent acts as that user through `agents exec <nazwa>
<komenda>` / `agent_api_run`, within per-agent permissions,
SELinux and audit; agent management stays with the human/root.
List and boundary test: `agents user list|show [nazwa]|test`,
in Linux `armani-agents user list|show|test`; the dual
identity (kernel + user, one agent person, not two)
is shown by `agentos identity` / `armani-agents identity`. **As a user
the agent generates its own ArmaniOS API key itself** for the system's programs,
applications and services: `sudo agents exec <nazwa> agents
api key generate` in the kernel, `sudo -u agent-<nazwa>
armani-agents api key generate` in Linux — generation works
only from that agent's account, someone else's key is rejected, the key
is shown once, the system keeps only its SHA-256, generation
and the half-year deadline (182 days), the audit never contains the key;
status and revocation: `agents api key status|revoke`.
Honestly: this is a key to ArmaniOS services, not an account with an external
provider — GitHub/GitLab/gcloud/LLM keys are still set by the human.

**Scripts, compilation and all languages (8.4):** agents can
create scripts and compile programs from available libraries
and repositories and program in all ArmaniOS languages.
`agentos code langs` prints the language registry
with compile/run commands and library sources;
`agentos code create <agent> <język> [nazwa]` creates an agent
script on JRK (`/mnt/jrk/agent-<agent>-<nazwa>.<ext>`, through
`kod write`, `kod` permission), and `agentos code compile|run
<agent> <język>` compiles/runs it with the language command
(`jezyki` permission). Every step goes through `agent_api_run`
of the named agent: per-agent permissions, SELinux, audit
and self-learning in the languages/coding domain; libraries are
crosslib/libs and the agent library, packages and repositories
are pulled by getit/pip/cargo/npm/gem under the
`getit`/`biblioteki` permissions. Kernel languages: armash/sh, Python,
Cython, C (Cython translator + crosslib ABI), Rust, Kotlin,
Ruby, JavaScript, Node.js, Java and HTML/CSS/JS — honestly
userspace subsets of the Brave engine, not full upstream
rustc/JVM/CRuby/V8. In the Linux edition the same interface
(`armani-agents code langs|create|compile|run|teach|lessons|
test`) uses real Debian compilers and interpreters
— gcc/g++, python3+pip, rustc+cargo, go, javac,
kotlinc, node+npm, ruby, perl, php, lua, sh (packages in the ISO,
a missing package on a platform does not break the build, and `code langs`
shows BRAK of the tool) — files in
`/var/lib/armani-agents/code/<agent>/`, the half-year grant
and audit apply as everywhere.

**Teaching other agents from mistakes (8.4):** if one
agent encounters a problem or makes a mistake, it teaches the others
so they do not make it in the future. Every error, permission
denial and unknown command of an agent goes to a shared
lesson registry (teacher, domain, command, note,
repeat counter; kernel: RAM ring 32, Linux:
`lessons.json`), the domain Q of the other agents drops slightly
(−15/−0,015 — they learn without making the mistake), and before
repeating the same command another agent gets
a warning with the teacher's lesson. List: `agentos learn
lessons` / `agentos code lessons` / `armani-agents learn
lessons`; manual lesson: `agentos code teach <agent>
<dziedzina> <notatka>`. Lessons do not change permissions —
a denial is still a denial, only everyone knows about it.

**Teaching other agents from experience (8.5):** an agent also teaches
from success — if it has already done something another agent
has not done yet, it shares experience with domain newcomers
(attempts = 0 in that domain). Every agent success
goes to a shared experience registry (mentor, domain,
command, note, counter, how many taught; kernel: RAM ring 32,
Linux: `experience.json`), a newcomer gets domain Q
+10/+0,010 (a light start without falsifying attempts and successes
and without changing permissions; each newcomer taught once per entry),
and before the first attempt at the same command a mentor hint.
List: `agentos learn experience` /
`armani-agents learn experience`; manual sharing
requires the mentor's own success in the domain:
`agentos learn share <agent> [dziedzina]` (an agent shares
only its own experience). Whoever has already tried a domain
is not taught from someone else's success — they have their own experience.

**Agent-vs-agent chess:** `agentos chess <agent1> <agent2> [max]`
plays a game of agents against each other, `agentos chess turniej|liga`
a round-robin tournament of enabled agents with read access; the engine is
minimax alpha-beta (depth 2 agent-vs-agent, 3 against
a human), each agent's evaluation weights (material/mobility/
king/center) updated after a game by the TD rule, PGN in RAM/JRK
(`agents learn raport`, `szachy nauka`). **Szachy** GUI
and terminal with full logic (castling, en passant,
promotion, checkmate/stalemate/draws); turn-based **Snake**. AI applications (Gemini/Grok/Claude/ChatGPT)
and Proton Mail have a GUI and local RAM sessions — real login,
API and E2E are not connected.

## Network

A real stack in the kernel: Ethernet, ARP, IPv4, ICMP, UDP, DHCP,
DNS (A/AAAA, DNS-over-TCP fallback), TCP, HTTP/1.0 GET/POST with redirect
handling, NTP (by default **ntp.zegar.umk.pl**). Drivers:
e1000 (x86_64), virtio-net (ARM/ARM64). Firewall INPUT/FORWARD DROP,
connection audit, agents only with the `siec` permission. Synchronous
stack, one TCP at a time, no TCP server.

**HTTPS:** TLS 1.3 (X25519, ChaCha20-Poly1305, SNI), a CA store
with 32 Mozilla roots and X.509 chain verification (RSA/ECDSA, SAN,
validity); without CRL/OCSP and CertificateVerify. **IPv6:** link-local,
SLAAC, NDP, ICMPv6, `ping6`, DNS AAAA; no TCP/IPv6.
**Tor:** `.onion` v3 validation, SOCKS5 client, Tor daemon with local
SOCKS5 127.0.0.1:9050, bootstrap, directory and guard→middle→exit circuit;
transport to the real network via upstream SOCKS5 (the kernel has no
Tor cell protocol), without upstream CONNECT is rejected.

Network and security tools are defensive: auditing one's own
network, passwords and devices; offensive commands are rejected and audited.
Remmina and PuTTY have GUI icons; usb-modeswitch, macchanger and adb are
terminal-based. The system's SSH transport is loopback and incompatible
with OpenSSH on the wire (agent keys have OpenSSH format).

## Security: all protections built into the kernel (7.1), SELinux and encryption

**SELinux MAC targeted (6.4, userspace interface 3.12):** contexts
`user:role:type:level`, modes Enforcing (default), Permissive
and Disabled. Human `unconfined_t`, root/sudo `sysadm_t`, kernel
`kernel_t`, agents `agent_t`/`agent_admin_t`/`agent_observer_t`.
Commands `selinux`, `sestatus`, `getenforce`, `setenforce`, `chcon`,
`restorecon`, `getsebool`, `setsebool`, `semanage`, `ausearch`,
`matchpathcon`, `ls -Z`, `id -Z`, `ps -Z` — each with `-help` and man.
Secrets (`secret_t`, `system.cfg`, `agenci.cfg`, SSH private keys)
inaccessible to a regular user and agents; policy change
human/root only; lockdown blocks weakening; denials in the AVC audit.
Mode, booleans and labels persistent on JRK. This is a native ArmaniOS
engine, not a port of Linux/libselinux or a binary `.pp` policy.

**All protections built into the kernel (7.1,
`security status|test|integrity|mitigations|random|log`,
`libsecurity` library):**

- **Compiler:** stack canary `-fstack-protector-strong`
  with a guard randomized at startup in boot asm (TSC x86_64,
  timer counter ARM/ARM64), zeroing of automatic
  variables (`-ftrivial-auto-var-init=zero`, enabled
  conditionally by a Makefile probe depending on compiler version),
  `-fno-delete-null-pointer-checks`, `-fwrapv`,
  `-fno-strict-aliasing`, format-security; x86_64 additionally
  **retpoline** and **CET** (`endbr64` in kernel code
  and the ring 3 runtime), ARM64 **branch-protection** (PAC/BTI).
- **x86_64 memory:** uniform kernel page tables **W^X/NX**
  (code RO+X, rodata RO+NX, data/stack/MMIO RW+NX, supervisor;
  verified by `usermode_wx_verify`), `CR0.WP`, **SMEP/SMAP**
  and **UMIP** when the CPU reports them. Ring 3 process: separate PML4,
  W^X of ELF segments, **guard page** below the stack, **stack ASLR**,
  **syscall filter** (allowlist `read`/`write`/`exit`, limits
  on calls and write bytes, denial audit), validation of user
  pointers with SMAP-aware copying, ELF without RWX,
  `PT_INTERP` and executable `PT_GNU_STACK`, entry only
  in an executable segment, **zeroing of process pages**
  on free.
- **x86_64 CPU mitigations:** **IBRS/STIBP/SSBD** enabled via
  `IA32_SPEC_CTRL` when the CPU reports them, **IBPB** on ring 3 process
  entry and exit; state shown by
  `security mitigations` (default QEMU `qemu64` does not report these features
  and the status says so directly).
- **Kernel CSPRNG:** SHA-256 DRBG with ratchet and reseed,
  entropy RDRAND/RDSEED/TSC (x86_64) or timer counter
  (ARM/ARM64) plus RTC; `security random [bajty]`,
  `crosslib call random_hex`, SSH keys and agent seeds
  draw from this generator.
- **Integrity:** SHA-256 of the `.text+.rodata` sections computed
  at startup and verified in constant time
  (`security integrity`), checksums of drivers
  and getit packages, newest-wins without duplication.
- **Policy:** SELinux MAC (above), accounts/sudo with audit,
  AI agent roles and permissions with command validation
  and rate limit, lockdown, `security log` audit, default
  firewall, JRK ChaCha20 encryption, TLS 1.3 with CA verification,
  newest-wins auto-update, constant-time comparison
  and secure memory zeroing as kernel primitives.

Honestly: no KASLR (fixed load address; ASLR applies to the
process stack), CET shadow stack enabled only with CPU
support and MSR/shadow page configuration (`endbr64` itself is
always in the code), no MMU W^X on ARM/ARM64 (reported
directly), auto-update checks the built-in manifest.

## Hardware, installer and settings

Hardware detection at boot and installation (`hardware`/`sprzet`/
`lshw`), newest-wins drivers, `.inf` installation. Legacy: ISA,
COM/LPT, PS/2, ATA/IDE, RTC, VGA/SVGA, floppy, Sound Blaster 16,
NE2000. Modern: NVMe, USB UHCI (real enumeration with hubs)
and EHCI/xHCI (port status), Wi-Fi 6/6E/7 (802.11 beacon
parser and WPA2-PSK; no card driver or firmware, so radio scan
is unavailable), Bluetooth, Intel/AMD/NVIDIA GPU, Thunderbolt,
TPM 2.0, virtio — many classes are detection/registry. AMD64:
AMD CPU and SVM/AMD-V detection, PCI GPU/chipset scan,
`amd-info`/`amd-gpu`, `libamd*`/`libhip` libraries (without amdgpu
acceleration or an SVM hypervisor). Sound: AC97 PCM DMA, HDA and virtio-sound
detection, GUI mixer.

**Installer** graphical in live: language, keyboard, disk, ESP+HOOD+JRK
partitions, user/password, getit, drivers, hardware,
summary, progress, reboot; real ATA PIO installation in QEMU,
boot from disk tested. **Rufus/ArmaniRufus** creates bootable
media (MBR/GPT, BIOS/UEFI, DD/ISO) with CRC32 verification; writing only
`sudo rufus write ZAPISZ`. **Zegar:** Europe/Warsaw by default, 19 zones
with DST. **Language and keyboard:** Polish and English, layouts `pl`,
`pl-qwertz`, `en-us`, `en-gb`; after installation persistent on JRK.

Multimedia: GIMP GUI (RAM canvas, layers, filters, PPM/BMP export),
VLC and GOM Audio GUI with playlists up to 32 items. **VLC** has
in its registry all supported video codecs (29: H.261,
MPEG-1/2/4, H.264, H.265, H.266/VVC, VP8, VP9, AV1, Theora,
VC-1, RealVideo, MJPEG, ProRes, DNxHD, CineForm, FFV1, Dirac,
Hap, Lagarith, HuffYUV, FLV1, VP6, SVQ3, Indeo, Cinepak, AVS2,
LCEVC), and **GOM Audio** all audio codecs (35: AAC, HE-AAC,
ALAC, MP1, MP2, MP3, FLAC, Vorbis, Opus, AC-3, E-AC-3, DTS,
DTS-HD, TrueHD, PCM, ADPCM, WMA, AMR-NB/WB, GSM, Speex, APE,
WavPack, TTA, DSD, ATRAC, RealAudio, Musepack, Shorten, QCELP,
EVRC, iLBC, G.711, G.722, G.726); plus 11 image codecs,
**75 codecs** in total (`codecs list wideo|audio|obraz`,
`vlc codecs`, `gom codecs`, `codecs show <kodek>`).
Container/codec recognition by header and extension
(MP4/MKV/WebM/AVI/MOV/TS/ASF/FLV/RealMedia/Ogg/WAV/FLAC/MP3
and audio formats). Playlists of both players:
`playlist list|add <plik>|remove <nr>|clear|shuffle on|off|
repeat off|one|all|save [plik.m3u]|load [plik.m3u]`
(M3U save/read on JRK, by default
`/mnt/jrk/vlc-playlist.m3u` and `/mnt/jrk/gom-playlist.m3u`),
plus play/pause/stop/next/prev/seek/volume/tempo,
subtitles and tracks in VLC and an equalizer in GOM. Real decoders
exist for PPM/BMP/PNG/GIF (pixels, opened in GIMP) and WAV PCM
and G.711 (samples played via AC97 DMA); MP3 and H.264 have
real parsers but not sample/pixel decoders; the other
codecs have their status directly in the registry (`rejestr` = no decoder),
so playing compressed video/audio files is a timeline
and a report, not frame/sample decoding.

## Repository structure

```text
arch/           boot and linker x86_64, ARM, ARM64 (+ aeabi.c);
                arch/amd64/ amd64 ISO build wrapper
boot/           HOOD BIOS (stage1/stage2) and HOOD UEFI
kernel/         ROBIN kernel and subsystems in C (including the
                browser_engine.c browser engine)
user/           ring 3 userspace runtime (browser_runtime.c,
                app_runtime.c, browser.ld)
tools/          check_help.py, test_qemu.py,
                test_kernel_features.py, make_images.py,
                make_font.py, make_wallpaper.py, make_ca_store.py,
                make_startup_voice.py, make_usermode_probe.py
linux/          installable Linux edition: build-iso.sh
                (amd64/arm64/armhf/riscv64) + overlay/
docs/           screenshots and installation instructions
private/        private startup voice (outside git)
AGENTS.md       project work rules
CHANGELOG.md    all changes, an entry after every commit
README.md       this file, always rewritten as a whole
.gitlab-ci.yml  CI: check_help + check_full + test-qemu
                + test-interrupts + test-usermode + test-browser
                + test-appclass + test-languages + test-media
                + test-full + test-security + test-crosslib
                + test-gcloud + test-gui + test-gitrepo
                + test-agents-access + test-agentos + test-platforms;
                boot-memory as a separate allow_failure job
Makefile        make / make images / make test-* / make run-*
LICENSE         MIT, author ArmaniJRK
```

Screenshots: [desktop](docs/pulpit.png),
[GUI yellow/green](docs/gui-zolty-zielony.png),
[agents](docs/agenci.png),
[brave](docs/brave.png), [brave-engine](docs/brave-engine.png),
[brave-homepage](docs/brave-homepage.png), [disks](docs/dyski.png),
[chess](docs/szachy.png), [atom](docs/atom.png),
[installer](docs/installer.png), [rufus](docs/rufus.png),
[protonmail](docs/protonmail.png), [gimp](docs/gimp.png),
[vlc](docs/vlc.png), [clock](docs/zegar.png),
[settings](docs/ustawienia.png) and the rest in `docs/`.

## What is NOT there (honestly)

- Tested only in QEMU; no test on real hardware
  or boot from a real USB.
- Ring 3/ELF userspace is only on x86_64: one process at a time,
  without a scheduler, VFS loader, PIE/dynamic linking or a full
  syscall ABI (only `read`/`write`/`exit`); application
  and language logic runs in ring 3 userspace, but the GUI
  compositor, framebuffer and privileged services stay in the kernel
  (hybrid model), and full GUI applications are not separate
  processes with their own windows. Hardware IRQs are masked (PIC remapped to
  32–47, stubs do EOI), input works by polling, PIT ~100 Hz.
  The page allocator addresses allocations below 1 GiB (the bitmap reaches
  4 GiB); SMEP/SMAP enabled only when the CPU reports them.
- Live state in RAM disappears after reboot (after installation JRK and configuration
  are persistent); JRK one directory level; foreign filesystems only
  detection/metadata.
- One TCP at a time, no TCP server or TCP/IPv6; TLS only 1.3
  ChaCha20, without CRL/OCSP and CertificateVerify; Tor without the cell
  protocol (upstream SOCKS5); Wi-Fi without a card driver (parser
  and WPA2-PSK exist, no association); Bluetooth detection; USB
  enumeration only UHCI; SSH transport incompatible with OpenSSH on the wire;
  getit downloads APT indexes but not `.deb` contents from a remote
  repo, without InRelease signature verification.
- The browser engine is an HTML/CSS/JS subset: without JIT, modules,
  `fetch`/XHR, canvas, images/video and external resources;
  document up to 16 KiB, inline script up to 1.5 KiB. Brave Rewards without
  a BAT wallet; VPN without WireGuard. AI applications and Proton without
  real login/API/E2E.
- Decoders only for PPM/BMP/PNG/GIF and WAV PCM/G.711 despite the registry of
  75 codecs — MP3/H.264 only parsers, the rest `rejestr` status;
  GIMP without XCF, canvas max. 64×48.
- SELinux is a native MAC engine compatible with the 3.12 userspace interface,
  not a port of Linux/libselinux; JRK without xattr.
- Win32/DOS and Python are minimal subsets; Cython translates only
  a C subset; Rust/Kotlin/Ruby/Java/Node.js are ArmaniOS subsets
  on the Brave JS engine (without full rustc/JVM/CRuby/V8, crate/gem/
  npm/Maven); cross-language libraries resolve literals
  with an FFI bridge at transpilation (without dynamic linking);
  self-learning for everything is simple, deterministic
  algorithms in the kernel and Linux edition (UCB/epsilon-greedy,
  Q-learning/TD, EMA, Elo for 24 domains and chess TD weights),
  not a neural network or external AI training — profiles learn
  from agent action results, they do not fine-tune LLM weights;
  kernel AgentOS has no background daemon — the queue is executed by
  `agentos tick|run|learn train|optimize|snake`, one
  chess game at a time, minimax depth 2 agent-vs-agent;
  optimize applies/measures eco savings and audits, it does not
  rewrite system code; agent Snake is a deterministic
  BFS/greedy auto-game on a small board, statistics in RAM.
- Protections: no KASLR, CET shadow stack only with CPU
  support, no MMU W^X on ARM/ARM64, IBRS/STIBP/SSBD/IBPB mitigations
  and RDRAND/RDSEED depend on CPU reports (default QEMU does not have them).
- git is a local JRK repository with a SHA-256 commit chain
  (ArmaniOS `.git` format): without the clone/fetch/push protocol,
  merge/rebase or upstream object compatibility; git-repo sync
  prepares the `.repo` structure, it does not clone contents.
- ARM/ARM64: text desktop, no live install, disk writing
  or AC97 (startup voice and owl do not play there); the browser,
  application and language engine runs there in the kernel
  as a fallback. The ROBIN kernel has no riscv64 or i386 port
  (i386 only HOOD BIOS); the Linux armhf/riscv64 edition has
  Chromium instead of Brave and was not tested on a physical
  SBC, and Raspberry Pi requires vendor firmware.
