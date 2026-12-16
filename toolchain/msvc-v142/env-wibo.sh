export HOME=/tmp
export TMP='Z:\tmp' TEMP='Z:\tmp'
TD_CL='/opt/toolchain/VC/Tools/MSVC/14.29.30133/bin/Hostx86/x86/cl.exe'
td_cl() {
  wibo "$TD_CL" "$@"
}
