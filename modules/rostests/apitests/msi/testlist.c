#define STANDALONE
#include <apitest.h>

extern void func_basicui(void);
extern void func_exeaction(void);
extern void func_filesource(void);
extern void func_folders(void);
extern void func_installdir(void);
extern void func_installend(void);
extern void func_msgbox(void);
extern void func_reboot(void);
extern void func_rollback(void);
extern void func_uiphase(void);

const struct test winetest_testlist[] =
{
    { "basicui", func_basicui },
    { "exeaction", func_exeaction },
    { "filesource", func_filesource },
    { "folders", func_folders },
    { "installdir", func_installdir },
    { "installend", func_installend },
    { "msgbox", func_msgbox },
    { "reboot", func_reboot },
    { "rollback", func_rollback },
    { "uiphase", func_uiphase },
    { 0, 0 }
};
