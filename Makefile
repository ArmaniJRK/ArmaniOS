# ArmaniOS - budowanie kernela na x86_64, arm (32-bit) i arm64.
# Potrzebne: clang + ld.lld (cross-compile), qemu-system-* do uruchomienia.

CLANG   ?= clang
# Zerowanie zmiennych automatycznych: nowszy clang/gcc przyjmuje
# sama flage, starszy clang z Debiana (bookworm, CI GitLaba)
# wymaga dodatkowego -enable-trivial-auto-var-init-zero-...,
# a kompilator bez wsparcia nie dostaje flagi wcale. Probe
# kompiluje pusty plik testowy przy kazdym uruchomieniu make,
# wiec Makefile dziala na kazdej wersji kompilatora.
AUTO_VAR_INIT := $(shell \
    if printf 'int armanios_auto_var_init_probe;\n' | \
        $(CLANG) -x c -ftrivial-auto-var-init=zero -c - -o /dev/null \
        >/dev/null 2>&1; then \
        echo -ftrivial-auto-var-init=zero; \
    elif printf 'int armanios_auto_var_init_probe;\n' | \
        $(CLANG) -x c -ftrivial-auto-var-init=zero \
        -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang \
        -c - -o /dev/null >/dev/null 2>&1; then \
        echo -ftrivial-auto-var-init=zero \
        -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang; \
    fi)
# Hardening kompilatora (ROBIN 7.1, wbudowane w kernel):
# stack canary, zerowanie zmiennych automatycznych (gdy
# kompilator je wspiera, patrz AUTO_VAR_INIT), brak
# optymalizacji zakladajacej brak null-deref/overflow UB,
# format-security. x86_64 dodatkowo retpoline + CET (endbr64),
# ARM64 branch-protection (PAC/BTI, hinty na starszym CPU).
CFLAGS  := -ffreestanding -fstack-protector-strong -fno-pie -fno-pic -nostdlib \
           $(AUTO_VAR_INIT) -fno-delete-null-pointer-checks \
           -fwrapv -fno-strict-aliasing -Wformat=2 -Wformat-security \
           -Wall -Wextra -O2 -Ikernel
X86_HARDEN := -mretpoline -fcf-protection=full
ARM64_HARDEN := -mbranch-protection=standard
BUILD   := build
X86_64_CFLAGS ?=
X86_64_PROBE_DEP := $(if $(findstring USERMODE_SELFTEST,$(X86_64_CFLAGS)),$(BUILD)/usermode_probe.h)
# Wszystkie naglowki kernela jako zaleznosci kazdej architektury:
# zmiana .h przebudowuje x86_64, ARM i ARM64 (powiazania plikow).
HEADERS := $(wildcard kernel/*.h)
# Prywatny dzwiek startowy (opcjonalny, poza repo): przebuduj
# kernel, gdy asset sie zmieni.
STARTUP_VOICE_H := $(wildcard private/startup_voice.h)

all: $(BUILD)/kernel-x86_64.bin $(BUILD)/kernel-arm.elf $(BUILD)/kernel-arm64.elf

$(BUILD):
	mkdir -p $(BUILD)

# --- x86_64 (Multiboot1, QEMU -kernel) ---
$(BUILD)/kernel-x86_64.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c $(HEADERS) arch/x86_64/arch.c arch/x86_64/boot.S arch/x86_64/usermode.S arch/x86_64/linker.ld $(X86_64_PROBE_DEP) $(BUILD)/browser_runtime.h $(BUILD)/app_runtime.h | $(BUILD)
	$(CLANG) --target=x86_64-elf $(CFLAGS) $(X86_HARDEN) $(X86_64_CFLAGS) -I$(BUILD) -DARCH_X86_64 -mcmodel=small -mno-red-zone -mno-mmx -mno-sse \
	    -fuse-ld=lld -Wl,--no-pie -T arch/x86_64/linker.ld \
	    arch/x86_64/boot.S arch/x86_64/usermode.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/x86_64/arch.c -o $@

# --- ARM 32-bit (QEMU virt, Cortex-A15) ---
$(BUILD)/kernel-arm.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm/arch.c arch/arm/aeabi.c arch/arm/boot.S arch/arm/linker.ld $(HEADERS) $(STARTUP_VOICE_H) | $(BUILD)
	$(CLANG) --target=arm-none-eabi -mcpu=cortex-a15 $(CFLAGS) -DARCH_ARM \
	    -fuse-ld=lld -Wl,--no-pie -T arch/arm/linker.ld \
	    arch/arm/boot.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm/arch.c arch/arm/aeabi.c -o $@

# --- ARM64 / AArch64 (QEMU virt, Cortex-A57) ---
$(BUILD)/kernel-arm64.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm64/arch.c arch/arm64/boot.S arch/arm64/linker.ld $(HEADERS) $(STARTUP_VOICE_H) | $(BUILD)
	$(CLANG) --target=aarch64-none-elf -mcpu=cortex-a57 $(CFLAGS) $(ARM64_HARDEN) -DARCH_ARM64 -mgeneral-regs-only \
	    -fuse-ld=lld -Wl,--no-pie -T arch/arm64/linker.ld \
	    arch/arm64/boot.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/agentos.c kernel/platform.c kernel/ed25519.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/cython.c kernel/selinux.c kernel/usermode.c kernel/browser.c kernel/browser_engine.c kernel/app_engine.c kernel/appclass.c kernel/languages.c kernel/crosslib.c kernel/gcloud.c kernel/gitrepo.c kernel/git.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm64/arch.c -o $@

# Probe ELF ring 3 (USERMODE_SELFTEST): generowany naglowek z
# statycznymi ELF64 do testu usermode; wlaczany przez
# make X86_64_CFLAGS=-DUSERMODE_SELFTEST.
$(BUILD)/usermode_probe.h: tools/make_usermode_probe.py | $(BUILD)
	python3 tools/make_usermode_probe.py $@

# Runtime przegladarki userspace ring 3 (ROBIN 6.7): statyczny
# ELF64 z silnikiem HTML/CSS/JS, osadzany w kernelu x86_64 jako
# naglowek bajtowy; ARM/ARM64 uzywa silnika w kernelu (fallback).
$(BUILD)/browser_runtime.elf: user/browser_runtime.c kernel/browser_engine.c kernel/browser_engine.h user/browser.ld | $(BUILD)
	$(CLANG) --target=x86_64-elf -ffreestanding -fno-stack-protector -fno-pie -fno-pic -nostdlib -Wall -Wextra -O2 -Ikernel -mretpoline -fcf-protection=full -mcmodel=small -mno-red-zone -mno-mmx -mno-sse -fuse-ld=lld -Wl,--no-pie -T user/browser.ld user/browser_runtime.c kernel/browser_engine.c -o $@

$(BUILD)/browser_runtime.h: $(BUILD)/browser_runtime.elf
	python3 -c "d=open('$<','rb').read(); open('$@','w').write('static const unsigned char browser_runtime_elf[]={'+','.join(str(b) for b in d)+'};\nstatic const unsigned long long browser_runtime_elf_len=%d;\n'%len(d))"

browser-runtime: $(BUILD)/browser_runtime.elf

# Runtime aplikacji userspace ring 3 (ROBIN 6.8): statyczny ELF64
# z logika aplikacji (kernel/app_engine.c), jak browser_runtime.
$(BUILD)/app_runtime.elf: user/app_runtime.c kernel/app_engine.c kernel/app_engine.h user/browser.ld | $(BUILD)
	$(CLANG) --target=x86_64-elf -ffreestanding -fno-stack-protector -fno-pie -fno-pic -nostdlib -Wall -Wextra -O2 -Ikernel -mretpoline -fcf-protection=full -mcmodel=small -mno-red-zone -mno-mmx -mno-sse -fuse-ld=lld -Wl,--no-pie -T user/browser.ld user/app_runtime.c kernel/app_engine.c -o $@

$(BUILD)/app_runtime.h: $(BUILD)/app_runtime.elf
	python3 -c "d=open('$<','rb').read(); open('$@','w').write('static const unsigned char app_runtime_elf[]={'+','.join(str(b) for b in d)+'};\nstatic const unsigned long long app_runtime_elf_len=%d;\n'%len(d))"

app-runtime: $(BUILD)/app_runtime.elf

# --- Uruchamianie w QEMU (konsola szeregowa w terminalu, wyjscie: Ctrl+A x) ---
$(BUILD)/kernel-x86_64.bin: $(BUILD)/kernel-x86_64.elf
	objcopy -O binary $< $@

run-x86_64: $(BUILD)/kernel-x86_64.bin
	qemu-system-x86_64 -kernel $< -nographic -serial mon:stdio

run-arm: $(BUILD)/kernel-arm.elf
	qemu-system-arm -machine virt -cpu cortex-a15 -kernel $< -nographic -serial mon:stdio

run-arm64: $(BUILD)/kernel-arm64.elf
	qemu-system-aarch64 -machine virt -cpu cortex-a57 -kernel $< -nographic -serial mon:stdio

# Test bootu w QEMU: x86_64/ARM/ARM64 sekwencyjnie, prompt armash
# i `uname -m` na kazdej architekturze (tools/test_qemu.py).
QEMU_TIMEOUT ?= 30
test-qemu: all
	python3 tools/test_qemu.py --timeout $(QEMU_TIMEOUT)

# Testy funkcji kernela w QEMU x86_64 (tools/test_kernel_features.py):
# interrupts - IDT wyjatkow, TSC/PIT, INT 21h DOS i UD2 procesu
# ring 3 (sprzetowe IRQ nadal polling); boot-memory - boot obrazu
# live przez HOOD BIOS (E820) i UEFI (GetMemoryMap, OVMF), mapa
# pamieci i alokator stron (wymaga obrazow: mtools, xorriso);
# usermode - ring 3, syscall int 0x80, loader ELF64, konta/sudo,
# SELinux Enforcing i bramka uprawnien agentow.
FEATURE_TIMEOUT ?= 60
# Boot obrazu live (HOOD BIOS + UEFI) na wolnym runnerze CI
# (TCG bez KVM) potrzebuje wiecej czasu niz boot -kernel.
BOOT_TIMEOUT ?= 180
test-interrupts: all
	python3 tools/test_kernel_features.py interrupts --timeout $(FEATURE_TIMEOUT)

test-boot-memory: images
	python3 tools/test_kernel_features.py boot-memory --timeout $(BOOT_TIMEOUT)

test-usermode: all
	python3 tools/test_kernel_features.py usermode --timeout $(FEATURE_TIMEOUT)

# Test silnika przegladarki w QEMU x86_64: runtime ring 3,
# HTML/CSS/JavaScript, Brave brave://engine-test, linki/przyciski,
# onclick, brave js, help/man (tools/test_kernel_features.py).
test-browser: all
	python3 tools/test_kernel_features.py browser --timeout $(FEATURE_TIMEOUT)

# Test klasyfikacji kernel/userspace i jezykow (ROBIN 6.8).
test-appclass: all
	python3 tools/test_kernel_features.py appclass --timeout $(FEATURE_TIMEOUT)

test-languages: all
	python3 tools/test_kernel_features.py languages --timeout $(FEATURE_TIMEOUT)

# Test multimediow (ROBIN 6.9): kodeki VLC/GOM i playlisty M3U.
test-media: all
	python3 tools/test_kernel_features.py media --timeout $(FEATURE_TIMEOUT)

# Test pelnej funkcjonalnosci (ROBIN 7.0): klasyfikacja 249/249,
# zaleznosci bibliotek/pakietow, appclass full/deps/ensure/verify.
test-full: all
	python3 tools/check_full.py
	python3 tools/test_kernel_features.py full --timeout $(FEATURE_TIMEOUT)

# Test zabezpieczen kernela (ROBIN 7.1): W^X, CSPRNG, integralnosc,
# mitigacje CPU, filtr syscalli, lockdown.
test-security: all
	python3 tools/test_kernel_features.py security --timeout $(FEATURE_TIMEOUT)

# Test bibliotek cross-jezykowych (ROBIN 7.1): jedno ABI dla
# C/Python/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML.
# Test Google Cloud CLI (ROBIN 7.2): gcloud/gsutil/bq,
# config/auth/test, -help/man, klasyfikacja i pakiet getit.
test-gcloud: all
	python3 tools/test_kernel_features.py gcloud --timeout $(FEATURE_TIMEOUT)

test-crosslib: all
	python3 tools/test_kernel_features.py crosslib --timeout $(FEATURE_TIMEOUT)

# Test GUI (ROBIN 7.3): zolty/zielony motyw okien, rozwijane
# menu pola wyboru i przyciski +,-,Wykonaj kazdej aplikacji.
test-gui: all
	python3 tools/test_kernel_features.py gui --timeout $(FEATURE_TIMEOUT)

# Test git-repo (ROBIN 7.5): repo/git-repo init/sample/sync/list/
# status/manifest, -help/man, klasyfikacja i pakiet getit.
test-gitrepo: all
	python3 tools/test_kernel_features.py gitrepo --timeout $(FEATURE_TIMEOUT)

# Test dostepu agentow (ROBIN 7.6): git/git-repo/gcloud/kazdy
# jezyk/biblioteki/wszystkie programy pod uprawnieniami i audytem.
test-agents-access: all
	python3 tools/test_kernel_features.py agents-access --timeout $(FEATURE_TIMEOUT)

# Test systemu zarzadzanego przez agentow (ROBIN 7.7): AgentOS,
# samonauka kazdego agenta i szachy agent-agent.
test-agentos: all
	python3 tools/test_kernel_features.py agentos --timeout $(FEATURE_TIMEOUT)

# Test platform (ROBIN 7.8): rejestr amd64/arm64/armhf/riscv64,
# aliasy, biezaca architektura, -help/man, klasyfikacja.
test-platforms: all
	python3 tools/test_kernel_features.py platforms --timeout $(FEATURE_TIMEOUT)

clean:
	rm -rf $(BUILD)

.PHONY: all run-x86_64 run-arm run-arm64 test-qemu test-interrupts test-boot-memory test-usermode test-browser test-appclass test-languages test-media test-full test-security test-crosslib test-gcloud test-gui test-gitrepo test-agents-access test-agentos test-platforms browser-runtime app-runtime clean

# --- HOOD BIOS (stage1 MBR + stage2 menu) ---
$(BUILD)/hood-stage1.bin: boot/hood_bios_stage1.S boot/stage1.ld | $(BUILD)
	$(CLANG) --target=i386-elf -nostdlib -fuse-ld=lld -Wl,--no-pie -T boot/stage1.ld $< -o $(BUILD)/hood-stage1.elf
	objcopy -O binary $(BUILD)/hood-stage1.elf $@

$(BUILD)/hood-stage2.bin: boot/hood_bios_stage2.S boot/stage2.ld | $(BUILD)
	$(CLANG) --target=i386-elf -nostdlib -fuse-ld=lld -Wl,--no-pie -T boot/stage2.ld $< -o $(BUILD)/hood-stage2.elf
	objcopy -O binary $(BUILD)/hood-stage2.elf $@

# --- HOOD UEFI (BOOTX64.EFI z osadzonym kernelem) ---
$(BUILD)/kernel_blob.h: $(BUILD)/kernel-x86_64.bin
	python3 -c "d=open('$<','rb').read(); open('$@','w').write('static const unsigned char kernel_blob[]={'+','.join(str(b) for b in d)+'};\nstatic const unsigned long long kernel_blob_len=%d;\n'%len(d))"

$(BUILD)/BOOTX64.EFI: boot/hood_uefi.c $(BUILD)/kernel_blob.h | $(BUILD)
	$(CLANG) --target=x86_64-unknown-windows -ffreestanding -fno-stack-protector \
	    -mno-red-zone -nostdlib -Wall -Wextra -O2 -I$(BUILD) \
	    -fuse-ld=lld -Wl,--no-pie -Wl,-subsystem:efi_application -Wl,-entry:efi_main \
	    $< -o $@

# --- Obrazy live: dysk (BIOS+UEFI) i ISO (El Torito BIOS+UEFI) ---
# Wymaga: mtools, xorriso.
images: $(BUILD)/armanios-live.img $(BUILD)/armanios-live.iso

# &: grouped target (GNU make >= 4.3) - jedna recepta buduje
# img i iso naraz, bez drugiego przebiegu make_images.py.
$(BUILD)/armanios-live.img $(BUILD)/armanios-live.iso &: $(BUILD)/hood-stage1.bin $(BUILD)/hood-stage2.bin $(BUILD)/kernel-x86_64.bin $(BUILD)/BOOTX64.EFI tools/make_images.py
	python3 tools/make_images.py

OVMF_CODE ?= /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS ?= $(BUILD)/OVMF_VARS.fd
$(OVMF_VARS): | $(BUILD)
	cp /usr/share/OVMF/OVMF_VARS_4M.fd $@

run-bios: $(BUILD)/armanios-live.img
	qemu-system-x86_64 -drive file=$<,format=raw,if=ide -boot order=c -display none -serial stdio

run-uefi: $(BUILD)/armanios-live.img $(OVMF_VARS)
	qemu-system-x86_64 -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,format=raw,file=$(OVMF_VARS) \
	    -drive file=$(BUILD)/armanios-live.img,format=raw,if=ide \
	    -display none -serial stdio

run-live: $(BUILD)/armanios-live.iso
	qemu-system-x86_64 -cdrom $< -boot order=d -display none -serial stdio

run-live-uefi: $(BUILD)/armanios-live.iso $(OVMF_VARS)
	qemu-system-x86_64 -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,format=raw,file=$(OVMF_VARS) \
	    -cdrom $(BUILD)/armanios-live.iso -display none -serial stdio

.PHONY: images run-bios run-uefi run-live run-live-uefi
