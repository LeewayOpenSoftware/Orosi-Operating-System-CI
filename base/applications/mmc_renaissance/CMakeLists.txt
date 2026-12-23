# Management Renaissance: the native management console (ORSI-INTEGRATION-PLAN.md, lane 1).
# The application sources under src/, resources/ and tests/ are the Codex delivery, imported
# unmodified (see NOTICE.md). The MFC42 adapter of the delivery is not built in Orosi.
# Built only here: the consoles are installed by the module lanes once they qualify.

# The delivery's MFC42 adapter (OrosiMfc42.dll, for the Windows Services snap-in) needs Microsoft
# WDK headers and an import library. Owner decision 2026-12-07: never in the Orosi tree, CI or images.
option(OROSI_MFC42_ADAPTER "Build the Management Renaissance MFC42 adapter (Windows reference testing only)" OFF)
if(OROSI_MFC42_ADAPTER)
    message(FATAL_ERROR "OROSI_MFC42_ADAPTER: the MFC42 adapter is not part of the Orosi tree; "
                        "build it from the Codex delivery on a Windows reference machine.")
endif()

# The sources reach Orosi files of the applications they succeed through "../upstream/...";
# serve those paths from the tree itself (one copy) via a configure-time mirror.
set(_mr_mirror ${CMAKE_CURRENT_BINARY_DIR}/mirror)
foreach(_f
        mmc_new/resources/mmc.ico
        mscutils/compmgmt.msc mscutils/devmgmt.msc mscutils/diskmgmt.msc mscutils/eventvwr.msc
        mscutils/services.msc mscutils/certmgr.msc mscutils/certlm.msc mscutils/lusrmgr.msc
        mscutils/certmgr/CCert.hpp)
    configure_file(${REACTOS_SOURCE_DIR}/base/applications/${_f}
                   ${_mr_mirror}/upstream/base/applications/${_f} COPYONLY)
endforeach()
file(MAKE_DIRECTORY ${_mr_mirror}/anchor)

file(GLOB _mr_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
list(REMOVE_ITEM _mr_sources
    ${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/window.cpp)

# msconfig's About page shows the identity winver shows, from the same source.
list(APPEND _mr_sources
    ${REACTOS_SOURCE_DIR}/base/applications/winver/src/system.cpp
    ${REACTOS_SOURCE_DIR}/dll/cpl/sysdm/smbios.c)

add_library(mmc_renaissance_core STATIC ${_mr_sources})
set_property(TARGET mmc_renaissance_core PROPERTY CXX_STANDARD 20)
set_property(TARGET mmc_renaissance_core PROPERTY CXX_STANDARD_REQUIRED ON)
set_target_cpp_properties(mmc_renaissance_core WITH_EXCEPTIONS WITH_RTTI)
target_compile_definitions(mmc_renaissance_core PUBLIC UNICODE _UNICODE NOMINMAX)
target_compile_definitions(mmc_renaissance_core PRIVATE OROSI_IN_TREE)
target_include_directories(mmc_renaissance_core PUBLIC src ${_mr_mirror}/anchor)
target_include_directories(mmc_renaissance_core PRIVATE ${REACTOS_SOURCE_DIR}/sdk/lib/udmihelp)
# The delivery is compiled as handed over; its one -Werror finding (settings.cpp:18) goes back to Codex.
if(NOT MSVC)
    target_compile_options(mmc_renaissance_core PRIVATE -Wno-misleading-indentation)
endif()
target_link_libraries(mmc_renaissance_core cppstl17 cpprt atl_classes comsupp uuid bcdstore udmihelp)
add_dependencies(mmc_renaissance_core psdk)

function(add_mmc_renaissance_program _target _console)
    add_executable(${_target} ${ARGN})
    set_property(TARGET ${_target} PROPERTY CXX_STANDARD 20)
    set_target_cpp_properties(${_target} WITH_EXCEPTIONS WITH_RTTI)
    target_include_directories(${_target} PRIVATE resources src ${_mr_mirror}/anchor ${REACTOS_SOURCE_DIR}/base/applications/winver/resources)
    set_module_type(${_target} ${_console} UNICODE)
    target_link_libraries(${_target} mmc_renaissance_core cppstl17 cpprt uuid)
    add_importlibs(${_target} cfgmgr32 cryptui comctl32 comdlg32 xmllite shell32 ole32 oleaut32
                   advapi32 samlib setupapi netapi32 crypt32 wevtapi shlwapi user32 gdi32 dwmapi uxtheme
                   oleacc pdh powrprof version ws2_32 iphlpapi winspool mpr ucrtbase kernel32 ntdll)
endfunction()

# One build per Windows execution level of the entry points it ships as (see the install below).
add_mmc_renaissance_program(mmc_renaissance win32gui src/main.cpp src/window.cpp resources/console_highest.rc)
add_mmc_renaissance_program(mmc_renaissance_invoker win32gui src/main.cpp src/window.cpp resources/console.rc)
add_mmc_renaissance_program(mmc_renaissance_admin win32gui src/main.cpp src/window.cpp resources/console_admin.rc)
target_compile_definitions(mmc_renaissance_admin PRIVATE OROSI_SYSTEM_CONFIGURATION_ONLY)

# The delivery's regression programs, for the Orosi VM legs.
add_mmc_renaissance_program(mmc_renaissance_provider_tests win32cui tests/providers.cpp resources/console.rc)
add_mmc_renaissance_program(mmc_renaissance_compatibility_tests win32cui tests/compatibility.cpp resources/console.rc)
# Orosi: operations of the Services, Device Manager and System Configuration modules with system readback (MR-ACCEPTANCE).
add_mmc_renaissance_program(mmc_renaissance_ops_tests win32cui tests/operations.cpp resources/console.rc)
add_mmc_renaissance_program(mmc_renaissance_evt_tests win32cui tests/event_views.cpp resources/console.rc)
add_mmc_renaissance_program(mmc_renaissance_disk_tests win32cui tests/disk_ops.cpp resources/console.rc)
# Independent COM host lifecycle (default mode); the "services" mode is Windows reference testing only.
add_mmc_renaissance_program(mmc_renaissance_host_tests win32cui tests/host.cpp resources/console.rc)
# Clean-room ADMX/ADML parser (gpedit Administrative Templates); host-runnable, no OS contracts.
add_mmc_renaissance_program(mmc_renaissance_admx_tests win32cui tests/admx.cpp resources/console.rc)
add_executable(mmc_renaissance_window_tests tests/window.cpp)
set_property(TARGET mmc_renaissance_window_tests PROPERTY CXX_STANDARD 20)
set_target_cpp_properties(mmc_renaissance_window_tests WITH_EXCEPTIONS WITH_RTTI)
set_module_type(mmc_renaissance_window_tests win32cui UNICODE)
target_link_libraries(mmc_renaissance_window_tests cppstl17 cpprt)
add_importlibs(mmc_renaissance_window_tests comctl32 user32 ucrtbase kernel32 ntdll)

# The console is the system mmc.exe, and it also ships under each Windows executable name of a
# module: the host selects the module from its own file name. The classic applications of these
# names live on in orosi_platform as *_classic.exe.
foreach(_mr_name mmc eventvwr perfmon)
    add_cd_file(TARGET mmc_renaissance DESTINATION reactos/system32 NAME_ON_CD ${_mr_name}.exe FOR all)
endforeach()
add_cd_file(TARGET mmc_renaissance_invoker DESTINATION reactos/system32 NAME_ON_CD msinfo32.exe FOR all)
add_cd_file(TARGET mmc_renaissance_admin DESTINATION reactos/system32 NAME_ON_CD msconfig.exe FOR all)

# msconfig.exe is an audited autoElevate component (uac/til-audit/msconfig-console.md): its in-box trusted
# image list row carries the hash of this linked binary; OrosiUpdateSvc writes the entry at start.
set(_til_inbox ${CMAKE_CURRENT_BINARY_DIR}/til-inbox.inf)
add_custom_command(OUTPUT ${_til_inbox}
    COMMAND ${CMAKE_COMMAND} -DOUT=${_til_inbox}
        "-DROWS=msconfig|%SystemRoot%\\System32\\msconfig.exe|$<TARGET_FILE:mmc_renaissance_admin>|1|0|uac/til-audit/msconfig-console.md"
        -P ${REACTOS_SOURCE_DIR}/sdk/cmake/til_inbox.cmake
    DEPENDS mmc_renaissance_admin ${REACTOS_SOURCE_DIR}/sdk/cmake/til_inbox.cmake VERBATIM)
add_custom_target(til_inbox ALL DEPENDS ${_til_inbox})
add_cd_file(TARGET til_inbox FILE ${_til_inbox} DESTINATION reactos/inf FOR all)

# Consoles that Windows ships as .msc and the Orosi tree has no descriptor for (mscutils has the rest).
foreach(_mr_msc fsmgmt gpedit perfmon secpol taskschd)
    add_cd_file(FILE ${CMAKE_CURRENT_SOURCE_DIR}/msc/${_mr_msc}.msc DESTINATION reactos/system32 FOR all)
endforeach()

# The regression programs stay under orosi_platform for the VM legs.
foreach(_mr_target mmc_renaissance_provider_tests mmc_renaissance_compatibility_tests mmc_renaissance_ops_tests
                   mmc_renaissance_host_tests mmc_renaissance_window_tests mmc_renaissance_disk_tests mmc_renaissance_evt_tests
                   mmc_renaissance_admx_tests)
    add_cd_file(TARGET ${_mr_target} DESTINATION reactos/system32/orosi_platform FOR all)
endforeach()

# gpedit Administrative Templates: the Orosi-authored ADMX/ADML definitions the console reads at runtime.
add_cd_file(FILE ${CMAKE_CURRENT_SOURCE_DIR}/policydefinitions/OrosiPolicies.admx DESTINATION reactos/PolicyDefinitions FOR all)
add_cd_file(FILE ${CMAKE_CURRENT_SOURCE_DIR}/policydefinitions/en-US/OrosiPolicies.adml DESTINATION reactos/PolicyDefinitions/en-US FOR all)
