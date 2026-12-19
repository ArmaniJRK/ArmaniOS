# ArmaniOS - budowanie kernela na x86_64, arm (32-bit) i arm64.
# Potrzebne: clang + ld.lld (cross-compile), qemu-system-* do uruchomienia.

CLANG   ?= clang
CFLAGS  := -ffreestanding -fstack-protector-strong -fno-pie -fno-pic -nostdlib \
           -Wall -Wextra -O2 -Ikernel
BUILD   := build
# Prywatny dzwiek startowy (opcjonalny, poza repo): przebuduj
# kernel, gdy asset sie zmieni.
STARTUP_VOICE_H := $(wildcard private/startup_voice.h)

all: $(BUILD)/kernel-x86_64.bin $(BUILD)/kernel-arm.elf $(BUILD)/kernel-arm64.elf

$(BUILD):
	mkdir -p $(BUILD)

# --- x86_64 (Multiboot1, QEMU -kernel) ---
$(BUILD)/kernel-x86_64.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c kernel/getit.h kernel/hood.h kernel/drivers.h kernel/agents.h kernel/security.h kernel/desktop.h kernel/users.h kernel/vfs.h kernel/snake.h kernel/chess.h kernel/fs.h kernel/tasks.h kernel/python.h kernel/ssh.h kernel/installer.h kernel/crypto.h kernel/tools.h kernel/armash.h kernel/input.h kernel/atom.h kernel/help.h kernel/programs.h kernel/editor.h kernel/exe.h kernel/win32.h kernel/agentlib.h kernel/remote.h kernel/busybox.h kernel/aiapps.h kernel/netstack.h kernel/tls.h kernel/tornet.h kernel/tordaemon.h kernel/libs.h kernel/vt.h kernel/protonmail.h kernel/media.h kernel/locale.h kernel/rufus.h kernel/amd.h kernel/persist.h kernel/wifi.h kernel/x509.h kernel/ca_store.h $(STARTUP_VOICE_H) kernel/font8x16.h kernel/wallpaper_bitmap.h kernel/bootinfo.h arch/x86_64/arch.c arch/x86_64/boot.S arch/x86_64/linker.ld | $(BUILD)
	$(CLANG) --target=x86_64-elf $(CFLAGS) -DARCH_X86_64 -mcmodel=small -mno-red-zone -mno-mmx -mno-sse \
	    -fuse-ld=lld -Wl,--no-pie -T arch/x86_64/linker.ld \
	    arch/x86_64/boot.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/x86_64/arch.c -o $@

# --- ARM 32-bit (QEMU virt, Cortex-A15) ---
$(BUILD)/kernel-arm.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm/arch.c arch/arm/aeabi.c arch/arm/boot.S arch/arm/linker.ld | $(BUILD)
	$(CLANG) --target=arm-none-eabi -mcpu=cortex-a15 $(CFLAGS) -DARCH_ARM \
	    -fuse-ld=lld -Wl,--no-pie -T arch/arm/linker.ld \
	    arch/arm/boot.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm/arch.c arch/arm/aeabi.c -o $@

# --- ARM64 / AArch64 (QEMU virt, Cortex-A57) ---
$(BUILD)/kernel-arm64.elf: kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm64/arch.c arch/arm64/boot.S arch/arm64/linker.ld | $(BUILD)
	$(CLANG) --target=aarch64-none-elf -mcpu=cortex-a57 $(CFLAGS) -DARCH_ARM64 -mgeneral-regs-only \
	    -fuse-ld=lld -Wl,--no-pie -T arch/arm64/linker.ld \
	    arch/arm64/boot.S kernel/kernel.c kernel/getit.c kernel/hood.c kernel/drivers.c kernel/agents.c kernel/security.c kernel/desktop.c kernel/users.c kernel/vfs.c kernel/snake.c kernel/chess.c kernel/fs.c kernel/tasks.c kernel/python.c kernel/ssh.c kernel/installer.c kernel/crypto.c kernel/tools.c kernel/armash.c kernel/input.c kernel/atom.c kernel/help.c kernel/programs.c kernel/editor.c kernel/exe.c kernel/win32.c kernel/agentlib.c kernel/remote.c kernel/busybox.c kernel/aiapps.c kernel/netstack.c kernel/tls.c kernel/tornet.c kernel/tordaemon.c kernel/libs.c kernel/vt.c kernel/protonmail.c kernel/media.c kernel/locale.c kernel/rufus.c kernel/amd.c kernel/persist.c kernel/wifi.c kernel/x509.c arch/arm64/arch.c -o $@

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

clean:
	rm -rf $(BUILD)

.PHONY: all run-x86_64 run-arm run-arm64 test-qemu clean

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

$(BUILD)/armanios-live.img $(BUILD)/armanios-live.iso: $(BUILD)/hood-stage1.bin $(BUILD)/hood-stage2.bin $(BUILD)/kernel-x86_64.bin $(BUILD)/BOOTX64.EFI tools/make_images.py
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
