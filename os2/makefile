# (c) Sigurd Fastenrath - 2026
# SPDX-License-Identifier: BSD-2-Clause
# Native ArcaOS build: MT7922 Linux mt76 queue lifecycle and Connac2 firmware transport (R0.9.0 full MT7922 hardware core plus staged NDIS/GenMAC/network contracts and WPA2/WPA3 RSN identification).
!ifndef %WATCOM
!error WATCOM must be set (e.g. C:\WATCOM)
!endif
!ifndef %DDK
!error DDK must be set (e.g. C:\MINIDDK)
!endif
!ifndef %DRV32KIT
!error DRV32KIT must point to the DRV32 Kit directory
!endif
WATCOM=$(%WATCOM)
DDK=$(%DDK)
DRV32KIT=$(%DRV32KIT)
.SUFFIXES:
.SUFFIXES: .sys .exe .obj .c .h .lrf .map
%PATH=$(DRV32KIT);$(DDK)\base\TOOLS;$(WATCOM)\BINP;$(WATCOM)\BINW;
%INCLUDE=.;..\include;$(DRV32KIT);$(WATCOM)\H;$(DDK)\base\h;$(DDK)\base32\h;$(DDK)\base\inc;$(DDK)\base32\inc;
%LIB=$(WATCOM)\lib386;$(WATCOM)\lib386\os2;$(DDK)\base32\lib;
CC=wcc386
LINK=wlink
C32DRVFLAGS=-q -bt=os2 -6s -obilmr -s -ze -zl -zq -zfp -zgp -ms -wx -zp4 -za99
CFLAGS=-q -bt=os2 -6s -bm -wx -s -obilmr -zp4 -zq -zm
OBJS=mt7922_mem.obj mt7922_init.obj mt7922_regmap.obj MT7922.obj mt7922_bar.obj mt7922_dma.obj mt7922_mt76_queue.obj mt7922_fw.obj mt7922_connac.obj mt7922_rx_parse.obj mt7922_net.obj mt7922_packet.obj mt7922_ndis.obj mt7922_worker.obj mt7922_wlan_ctrl.obj mt7922_genmac.obj mt7922_bridge.obj mt7922_power.obj mt7922_recovery.obj mt7922_regulatory.obj mt7922_station.obj mt7922_agg.obj mt7922_dataq.obj mt7922_stats.obj mt7922_network.obj mt7922_xwlan.obj mt7922_wpa.obj
all: MT7922.SYS MT7922TEST.EXE MT7922FWCHK.EXE MT7922FWLOAD.EXE MT7922LXCHK.EXE MT7922AUTO.EXE
mt7922_mem.obj: ..\src\mt7922_mem.c
  $(CC) $(C32DRVFLAGS) -fo=mt7922_mem.obj ..\src\mt7922_mem.c
mt7922_init.obj: ..\src\mt7922_init.c ..\include\mt7922_init.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_init.obj ..\src\mt7922_init.c
mt7922_regmap.obj: ..\src\mt7922_regmap.c ..\include\mt7922_regmap.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_regmap.obj ..\src\mt7922_regmap.c
MT7922.obj: MT7922.c ..\include\mt7922_network.h ..\include\mt7922_ioctl.h ..\include\mt7922_connac.h $(DDK)\base\h\strategy.h ..\include\mt7922_dma.h ..\include\mt7922_ids.h ..\include\mt7922_ioctl.h ..\include\mt7922_bar.h ..\include\mt7922_regs_R005_reference.h ..\include\mt7922_connac.h ..\include\mt7922_mt76_queue.h ..\include\mt7922_regmap.h ..\include\mt7922_rx_parse.h ..\include\mt7922_xwlan.h ..\include\mt7922_wpa.h
  $(CC) $(C32DRVFLAGS) -fo=MT7922.obj MT7922.c
mt7922_bar.obj: ..\src\mt7922_bar.c ..\include\mt7922_ioctl.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_bar.obj ..\src\mt7922_bar.c
mt7922_dma.obj: ..\src\mt7922_dma.c ..\include\mt7922_dma.h ..\include\mt7922_fw.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_dma.obj ..\src\mt7922_dma.c
mt7922_mt76_queue.obj: ..\src\mt7922_mt76_queue.c ..\include\mt7922_mt76_queue.h ..\include\mt7922_fw.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_mt76_queue.obj ..\src\mt7922_mt76_queue.c
mt7922_fw.obj: ..\src\mt7922_fw.c ..\include\mt7922_fw.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_fw.obj ..\src\mt7922_fw.c
mt7922_connac.obj: ..\src\mt7922_connac.c ..\include\mt7922_connac.h ..\include\mt7922_fw.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_connac.obj ..\src\mt7922_connac.c
mt7922_rx_parse.obj: ..\src\mt7922_rx_parse.c ..\include\mt7922_rx_parse.h ..\include\mt7922_fw.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_rx_parse.obj ..\src\mt7922_rx_parse.c

mt7922_net.obj: ..\src\mt7922_net.c ..\include\mt7922_net.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_net.obj ..\src\mt7922_net.c
mt7922_packet.obj: ..\src\mt7922_packet.c ..\include\mt7922_packet.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_packet.obj ..\src\mt7922_packet.c
mt7922_ndis.obj: ..\src\mt7922_ndis.c ..\include\mt7922_ndis.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_ndis.obj ..\src\mt7922_ndis.c
mt7922_worker.obj: ..\src\mt7922_worker.c ..\include\mt7922_worker.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_worker.obj ..\src\mt7922_worker.c
mt7922_wlan_ctrl.obj: ..\src\mt7922_wlan_ctrl.c ..\include\mt7922_wlan_ctrl.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_wlan_ctrl.obj ..\src\mt7922_wlan_ctrl.c
mt7922_genmac.obj: ..\src\mt7922_genmac.c ..\include\mt7922_genmac.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_genmac.obj ..\src\mt7922_genmac.c
mt7922_bridge.obj: ..\src\mt7922_bridge.c ..\include\mt7922_bridge.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_bridge.obj ..\src\mt7922_bridge.c
mt7922_power.obj: ..\src\mt7922_power.c ..\include\mt7922_power.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_power.obj ..\src\mt7922_power.c
mt7922_recovery.obj: ..\src\mt7922_recovery.c ..\include\mt7922_recovery.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_recovery.obj ..\src\mt7922_recovery.c
mt7922_regulatory.obj: ..\src\mt7922_regulatory.c ..\include\mt7922_regulatory.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_regulatory.obj ..\src\mt7922_regulatory.c


mt7922_station.obj: ..\src\mt7922_station.c ..\include\mt7922_station.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_station.obj ..\src\mt7922_station.c
mt7922_agg.obj: ..\src\mt7922_agg.c ..\include\mt7922_agg.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_agg.obj ..\src\mt7922_agg.c
mt7922_dataq.obj: ..\src\mt7922_dataq.c ..\include\mt7922_dataq.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_dataq.obj ..\src\mt7922_dataq.c
mt7922_stats.obj: ..\src\mt7922_stats.c ..\include\mt7922_stats.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_stats.obj ..\src\mt7922_stats.c


mt7922_network.obj: ..\src\mt7922_network.c ..\include\mt7922_network.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_network.obj ..\src\mt7922_network.c

mt7922_xwlan.obj: ..\src\mt7922_xwlan.c ..\include\mt7922_xwlan.h ..\include\mt7922_rx_parse.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_xwlan.obj ..\src\mt7922_xwlan.c

mt7922_wpa.obj: ..\src\mt7922_wpa.c ..\include\mt7922_wpa.h
  $(CC) $(C32DRVFLAGS) -i=..\include -fo=mt7922_wpa.obj ..\src\mt7922_wpa.c

MT7922.SYS: $(OBJS) makefile $(DRV32KIT)\Drv32.lib $(DDK)\base32\lib\kee.lib $(DDK)\base\lib\os2386p.lib
  @%create MT7922.lrf
  @%append MT7922.lrf name MT7922.SYS
  @%append MT7922.lrf format os2 lx phys
  @%append MT7922.lrf option mixed1632,nostub,align=4
  @%append MT7922.lrf option quiet,map,int,verbose,caseexact,eliminate sort global
  @%append MT7922.lrf option stack=0
  @%append MT7922.lrf segment _TEXT PRELOAD CONFORMING IOPL DYNAMIC
  @%append MT7922.lrf segment TYPE DATA SHARED
  @%append MT7922.lrf file $(DRV32KIT)\Drv32.lib(header)
  @%append MT7922.lrf file mt7922_mem.obj
  @%append MT7922.lrf file mt7922_init.obj
  @%append MT7922.lrf file mt7922_regmap.obj
  @%append MT7922.lrf file MT7922.obj
  @%append MT7922.lrf file mt7922_bar.obj
  @%append MT7922.lrf file mt7922_dma.obj
  @%append MT7922.lrf file mt7922_mt76_queue.obj
  @%append MT7922.lrf file mt7922_fw.obj
  @%append MT7922.lrf file mt7922_connac.obj
  @%append MT7922.lrf file mt7922_rx_parse.obj
  @%append MT7922.lrf file mt7922_net.obj
  @%append MT7922.lrf file mt7922_packet.obj
  @%append MT7922.lrf file mt7922_ndis.obj
  @%append MT7922.lrf file mt7922_worker.obj
  @%append MT7922.lrf file mt7922_wlan_ctrl.obj
  @%append MT7922.lrf file mt7922_genmac.obj
  @%append MT7922.lrf file mt7922_bridge.obj
  @%append MT7922.lrf file mt7922_power.obj
  @%append MT7922.lrf file mt7922_recovery.obj
  @%append MT7922.lrf file mt7922_regulatory.obj
  @%append MT7922.lrf file mt7922_station.obj
  @%append MT7922.lrf file mt7922_agg.obj
  @%append MT7922.lrf file mt7922_dataq.obj
  @%append MT7922.lrf file mt7922_stats.obj
  @%append MT7922.lrf file mt7922_network.obj
  @%append MT7922.lrf file mt7922_xwlan.obj
  @%append MT7922.lrf file mt7922_wpa.obj
  @%append MT7922.lrf library $(DRV32KIT)\Drv32.lib
  @%append MT7922.lrf library $(DDK)\base32\lib\kee.lib
  @%append MT7922.lrf library $(DDK)\base\lib\os2386p.lib
  $(LINK) @MT7922.lrf
  @%erase MT7922.lrf
MT7922AUTO.EXE: ..\tools\MT7922AUTO.C
  wcc386 $(CFLAGS) -fo=MT7922AUTO.obj ..\tools\MT7922AUTO.C
  wlink debug all format os2 flat name MT7922AUTO.EXE file MT7922AUTO.obj option eliminate,quiet
MT7922LXCHK.EXE: ..\tools\MT7922LXCHK.C
  wcc386 $(CFLAGS) -fo=MT7922LXCHK.obj ..\tools\MT7922LXCHK.C
  wlink debug all format os2 flat name MT7922LXCHK.EXE file MT7922LXCHK.obj option eliminate,quiet
MT7922TEST.EXE: ..\tools\MT7922TEST.C ..\include\mt7922_ioctl.h
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922TEST.obj ..\tools\MT7922TEST.C
  wlink debug all format os2 flat name MT7922TEST.EXE file MT7922TEST.obj option eliminate,quiet
MT7922FWCHK.EXE: ..\tools\MT7922FWCHK.C ..\src\mt7922_fw.c ..\include\mt7922_fw.h
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWCHK.obj ..\tools\MT7922FWCHK.C
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWCHK_FW.obj ..\src\mt7922_fw.c
  wlink debug all format os2 flat name MT7922FWCHK.EXE file MT7922FWCHK.obj,MT7922FWCHK_FW.obj option eliminate,quiet
MT7922FWLOAD.EXE: ..\tools\MT7922FWLOAD.C ..\src\mt7922_sae.c ..\include\mt7922_sae.h ..\src\mt7922_fw.c ..\src\mt7922_connac.c ..\src\mt7922_rx_parse.c ..\src\mt7922_wpa.c ..\src\mt7922_ip.c ..\include\mt7922_ip.h ..\include\mt7922_wpa.h ..\include\mt7922_rx_parse.h ..\include\mt7922_connac.h ..\include\mt7922_fw.h ..\include\mt7922_ioctl.h
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD.obj ..\tools\MT7922FWLOAD.C
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_FW.obj ..\src\mt7922_fw.c
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_CONNAC.obj ..\src\mt7922_connac.c
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_RX.obj ..\src\mt7922_rx_parse.c
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_WPA.obj ..\src\mt7922_wpa.c
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_IP.obj ..\src\mt7922_ip.c
  wcc386 $(CFLAGS) -i=..\include -fo=MT7922FWLOAD_SAE.obj ..\src\mt7922_sae.c
  wlink debug all format os2 flat name MT7922FWLOAD.EXE file MT7922FWLOAD.obj,MT7922FWLOAD_FW.obj,MT7922FWLOAD_CONNAC.obj,MT7922FWLOAD_RX.obj,MT7922FWLOAD_WPA.obj,MT7922FWLOAD_IP.obj,MT7922FWLOAD_SAE.obj option eliminate,quiet
clean: .symbolic
  @if exist *.obj @del *.obj
  @if exist *.sys @del *.sys
  @if exist *.exe @del *.exe
  @if exist *.map @del *.map
  @if exist *.lrf @del *.lrf
