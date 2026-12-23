#pragma once
#include "console.hpp"
#include "../resources/msconfig_res.h"
#include <initializer_list>
namespace orosi {
Text msconfigText(UINT id);
Text msconfigFormat(UINT id,std::initializer_list<DWORD_PTR> args);
INT_PTR CALLBACK msconfigAboutPage(HWND h,UINT m,WPARAM w,LPARAM l);
INT_PTR CALLBACK msconfigLegacyPage(HWND h,UINT m,WPARAM w,LPARAM l);
bool reportedAsWorkstation();
void reportAsWorkstation(bool on);
}
