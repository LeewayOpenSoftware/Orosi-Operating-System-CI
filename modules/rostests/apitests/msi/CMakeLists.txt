
add_executable(msi_apitest basicui.c exeaction.c filesource.c folders.c installdir.c installend.c msgbox.c reboot.c rollback.c testlist.c uiphase.c)
set_module_type(msi_apitest win32cui)
add_importlibs(msi_apitest msi advapi32 shell32 user32 msvcrt kernel32)
add_rostests_file(TARGET msi_apitest)
