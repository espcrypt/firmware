INCLUDE "memory.x"
INCLUDE "alias.x"
INCLUDE "device/ld/esp32/appdesc.x"

/* From here on this is esp32.x of esp-hal, but with the stack at the end of
   the memory behind that of the ROM. The rest of the first part of the memory
   is then heap, in one piece. */
ENTRY(ESP32Reset)

PROVIDE(__pre_init = DefaultPreInit);
PROVIDE(__zero_bss = default_mem_hook);
PROVIDE(__init_data = default_mem_hook);
PROVIDE(__post_init = default_post_init);

INCLUDE exception.x
INCLUDE "fixups/rtc_fast_rwdata_dummy.x"

SECTIONS {
  INCLUDE "rwtext.x"
  INCLUDE "rwdata.x"
}
INCLUDE "rodata.x"
INCLUDE "text.x"
INCLUDE "rtc_fast.x"
INCLUDE "rtc_slow.x"

SECTIONS {
  .heap (NOLOAD) : ALIGN(8)
  {
    _heap_start = ABSOLUTE(.);
    . = ORIGIN(RWDATA) + LENGTH(RWDATA);
    _heap_end = ABSOLUTE(.);
  } > RWDATA

  .dram2_uninit (NOLOAD) : ALIGN(8)
  {
    *(.dram2_uninit)
    . = ALIGN(16);
    _stack_end = ABSOLUTE(.);
    _stack_end_cpu0 = ABSOLUTE(.);
    __stack_chk_guard = ABSOLUTE(_stack_end) + 60;
    . = ORIGIN(dram2_seg) + LENGTH(dram2_seg) - 15;
    _stack_start = ABSOLUTE(.);
    _stack_start_cpu0 = ABSOLUTE(.);
  } > dram2_seg
}
INCLUDE "metadata.x"

EXTERN(DefaultHandler);
EXTERN(WIFI_EVENT);

INCLUDE "device.x"
INCLUDE "hal-defaults.x"
