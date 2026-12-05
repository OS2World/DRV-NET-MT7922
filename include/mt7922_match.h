/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_MATCH_H
#define MT7922_MATCH_H

/* Use plain C types so this header is usable with older OS/2 compilers. */
int mt7922_match_exact(unsigned short vendor, unsigned short device,
                       unsigned short subvendor, unsigned short subdevice);
int mt7922_match_chip(unsigned short vendor, unsigned short device);
int mt7922_is_reference(unsigned short vendor, unsigned short device,
                        unsigned short subvendor, unsigned short subdevice);

#endif /* MT7922_MATCH_H */
