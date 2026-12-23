
spec2def(sysdm.cpl sysdm.spec)

list(APPEND SOURCE
    advanced.c
    environment.c
    hardprof.c
    hardware.c
    licence.c
    performance.c
    protection.c
    startrec.c
    sysdm.c
    userprofile.c
    virtmem.c
    precomp.h)

file(GLOB sysdm_rc_deps resources/*.*)
add_rc_deps(sysdm.rc ${sysdm_rc_deps})

add_library(sysdm MODULE
    ${SOURCE}
    sysdm.rc
    updrevert.c
    ${REACTOS_SOURCE_DIR}/base/applications/cmdutils/libernt-update/service_client.c
    ${CMAKE_CURRENT_BINARY_DIR}/sysdm.def)

set_module_type(sysdm cpl UNICODE)
target_link_libraries(sysdm libservicing uuid)
add_importlibs(sysdm advapi32 wintrust crypt32 setupapi user32 gdi32 comctl32 comdlg32 shell32 shlwapi ole32 msvcrt kernel32 ntdll)
add_pch(sysdm precomp.h SOURCE)
add_cd_file(TARGET sysdm DESTINATION reactos/system32 FOR all)
