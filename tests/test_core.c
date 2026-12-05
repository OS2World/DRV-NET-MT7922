#include <stdio.h>
#include "mt7922_core.h"

static int check(const char *name, int ok)
{
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", name);
        return 1;
    }
    printf("PASS: %s\n", name);
    return 0;
}

int main(void)
{
    struct mt7922_pci_identity pci;
    struct mt7922_adapter adapter;
    int failures = 0;

    pci.vendor = 0x14C3u;
    pci.device = 0x0616u;
    pci.subvendor = 0x105Bu;
    pci.subdevice = 0xE0DFu;
    pci.revision = 0x00u;

    failures += check("G14 device identified",
        mt7922_core_identify(&pci, &adapter) == MT7922_OK);
    failures += check("state advances only to PCI matched",
        adapter.state == MT7922_STATE_PCI_MATCHED);
    failures += check("OEM subsystem retained",
        adapter.pci.subvendor == 0x105Bu && adapter.pci.subdevice == 0xE0DFu);
    failures += check("state string is stable",
        mt7922_state_name(adapter.state)[0] == 'p');

    pci.vendor = 0x8086u;
    failures += check("non-MediaTek device not claimed",
        mt7922_core_identify(&pci, &adapter) == MT7922_ERR_NO_DEVICE);

    failures += check("null PCI identity rejected",
        mt7922_core_identify(0, &adapter) == MT7922_ERR_ARGUMENT);
    return failures ? 1 : 0;
}
