#ifndef AMD_H
#define AMD_H
/* Wsparcie AMD64 (ROBIN 5.3): wykrywanie CPU AMD (CPUID),
   SVM (AMD-V), GPU AMD/ATI i chipsetu AMD na PCI, biblioteki
   libamd/libamd-cpu/libamdgpu/libhip i programy amd-info/amd-gpu.
   Uczciwie: wykrywanie i raport, bez akceleracji GPU/ROCm. */
int amd_is_amd(void);        /* vendor AuthenticAMD (x86_64) */
int amd_svm_available(void); /* AMD-V/SVM wg CPUID 80000001 */
int amd_gpu_count(void);     /* urzadzenia PCI vendor 1002 klasa VGA/3D */
int amd_chipset_count(void); /* urzadzenia PCI vendor 1022 */
int amd_handle(const char *line);
#endif
