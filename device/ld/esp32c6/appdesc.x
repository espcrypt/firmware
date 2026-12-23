SECTIONS {
  .rodata_desc : ALIGN(4)
  {
    KEEP(*(.flash.appdesc));
    KEEP(*(.flash.appdesc.*));
  } > RODATA
}
INSERT BEFORE .rodata_desc;

/* The messages of the radio library. Its log is off, so nothing reads them:
   they get an address, but no place in flash. */
SECTIONS {
  .wifi_messages 0x42000020 (INFO) : { *(.rodata_wlog_*.*) }
}
INSERT BEFORE .rodata_desc;
