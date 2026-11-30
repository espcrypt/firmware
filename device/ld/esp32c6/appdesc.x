SECTIONS {
  .rodata_desc : ALIGN(4)
  {
    KEEP(*(.flash.appdesc));
    KEEP(*(.flash.appdesc.*));
  } > RODATA
}
INSERT BEFORE .rodata_desc;
