/* (c) Sigurd Fastenrath - 2026 */
/* HOST-TEST STAND-IN ONLY (gcc host tests). Not the DRV32 kit file and not
 * copied from it: written anew on 23.11.2026 from the PCI Local Bus
 * Specification (type-0 configuration header, capability list, PCI power
 * management capability). Only the identifier names match the names the
 * driver uses, so that the same source compiles on the host; the native
 * Open Watcom build on ArcaOS includes pci_regs.h from %DRV32KIT%, which is
 * never part of this project. (Up to R0.9.9.5 this file held seven lines
 * taken from the kit header; they were replaced by this version.) */
#ifndef HOST_STUB_PCI_REGS_H
#define HOST_STUB_PCI_REGS_H

/* configuration header, byte offsets */
#define PCI_VENDOR_ID                   0x00
#define PCI_DEVICE_ID                   0x02
#define PCI_COMMAND                     0x04
#define PCI_STATUS                      0x06
#define PCI_REVISION_ID                 0x08
#define PCI_HEADER_TYPE                 0x0E
#define PCI_BASE_ADDRESS_0              0x10
#define PCI_BASE_ADDRESS_1              0x14
#define PCI_SUBSYSTEM_VENDOR_ID         0x2C
#define PCI_CAPABILITY_LIST             0x34
#define PCI_INTERRUPT_LINE              0x3C
#define PCI_INTERRUPT_PIN               0x3D

/* command register bits: I/O space, memory space, bus master */
#define PCI_COMMAND_IO                  0x0001
#define PCI_COMMAND_MEMORY              0x0002
#define PCI_COMMAND_MASTER              0x0004

/* status register: bit 4 = capability list present */
#define PCI_STATUS_CAP_LIST             0x0010

/* header type field (bits 6:0); 0 = ordinary device */
#define PCI_HEADER_TYPE_NORMAL          0x00

/* base address register: bit 0 space, bits 2:1 type, bit 3 prefetchable */
#define PCI_BASE_ADDRESS_SPACE          0x01
#define PCI_BASE_ADDRESS_SPACE_MEMORY   0x00
#define PCI_BASE_ADDRESS_SPACE_IO       0x01
#define PCI_BASE_ADDRESS_MEM_TYPE_MASK  0x06
#define PCI_BASE_ADDRESS_MEM_TYPE_64    0x04
#define PCI_BASE_ADDRESS_MEM_PREFETCH   0x08
#define PCI_BASE_ADDRESS_MEM_MASK       (~0x0000000FUL)

/* capability list entry: byte 0 id, byte 1 next pointer */
#define PCI_CAP_LIST_ID                 0x00
#define PCI_CAP_LIST_NEXT               0x01
#define PCI_CAP_ID_PM                   0x01

/* power management capability: PMCSR at +4, bits 1:0 power state */
#define PCI_PM_CTRL                     0x04
#define PCI_PM_CTRL_STATE_MASK          0x0003
#define PCI_PM_CTRL_STATE_D0            0x0000

#endif
