
spec2def(icu.dll icu.spec ADD_IMPORTLIB)

list(APPEND SOURCE
    ucnv.c
    ${CMAKE_CURRENT_BINARY_DIR}/icu.def)

add_library(icu MODULE ${SOURCE})
set_module_type(icu win32dll)
add_importlibs(icu msvcrt kernel32 ntdll)
include(${REACTOS_SOURCE_DIR}/submodules/icu-payload.cmake)

if(ICU_PAYLOAD_DLL)
    add_cd_file(FILE "${ICU_PAYLOAD_DLL}" DESTINATION reactos/system32 FOR all)
    add_cd_file(FILE "${ICU_PAYLOAD_LICENSE}" DESTINATION reactos/3rdParty FOR all)
else()
    add_cd_file(TARGET icu DESTINATION reactos/system32 FOR all)
endif()
