// Orosi: the About and Legacy pages of System Configuration (msconfig.exe). Windows 11 has neither.
#include "console.hpp"
#include <algorithm>
#include <iterator>
#include <commctrl.h>
#include <winternl.h>
extern "C" {
#include <powrprof.h>
}
#include "msconfig_pages.hpp"
#include "../../winver/src/system.hpp"
extern "C" BOOL GetSystemName(PWSTR buffer,SIZE_T count); // dll/cpl/sysdm/smbios.c
namespace orosi {
Text msconfigText(UINT id){const wchar_t* p=nullptr;int n=LoadStringW(GetModuleHandleW(nullptr),id,reinterpret_cast<LPWSTR>(&p),0);return n>0?Text(p,size_t(n)):Text{};}
Text msconfigFormat(UINT id,std::initializer_list<DWORD_PTR> args){
    Text f=msconfigText(id);wchar_t out[256]{};DWORD_PTR a[4]{};size_t i=0;for(auto v:args)if(i<4)a[i++]=v;
    DWORD n=FormatMessageW(FORMAT_MESSAGE_FROM_STRING|FORMAT_MESSAGE_ARGUMENT_ARRAY,f.c_str(),0,0,out,DWORD(std::size(out)),reinterpret_cast<va_list*>(a));return Text(out,n);
}
namespace {
constexpr wchar_t ProductTypeKey[]=L"SYSTEM\\CurrentControlSet\\Control\\ReactOS\\Settings\\Version";
constexpr wchar_t ProcessorKey[]=L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
constexpr wchar_t HomePage[]=L"https://libernt.com/";
constexpr UINT_PTR UptimeTimer=1;

Text hardware(const wchar_t* key,const wchar_t* value){
    wchar_t b[256]{};DWORD n=sizeof(b)-sizeof(wchar_t);if(RegGetValueW(HKEY_LOCAL_MACHINE,key,value,RRF_RT_REG_SZ,nullptr,b,&n)!=ERROR_SUCCESS)return {};
    Text t;for(const wchar_t* p=b;*p;++p)if(!iswspace(*p)||(!t.empty()&&t.back()!=L' '))t+=iswspace(*p)?L' ':*p;while(!t.empty()&&t.back()==L' ')t.pop_back();return t;
}
Text shortProcessor(Text t){
    if(auto at=t.find(L" @");at!=Text::npos)t.resize(at);
    for(const wchar_t* mark:{L"(R)",L"(TM)",L"(r)",L"(tm)",L" CPU"})for(auto at=t.find(mark);at!=Text::npos;at=t.find(mark))t.erase(at,wcslen(mark));return t;
}
Text localNumber(double v){
    wchar_t raw[32]{},point[8]{},sep[8]{},out[48]{};swprintf_s(raw,L"%.2f",v);GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT,LOCALE_SDECIMAL,point,8);GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT,LOCALE_STHOUSAND,sep,8);
    NUMBERFMTW f{2,1,3,point,sep,1};return GetNumberFormatEx(LOCALE_NAME_USER_DEFAULT,0,raw,&f,out,48)?Text(out):Text(raw);
}
Text memorySize(){
    MEMORYSTATUSEX m{sizeof(m)};if(!GlobalMemoryStatusEx(&m))return {};double v=double(m.ullTotalPhys)/(1024.0*1024.0);const wchar_t* unit=L" MB";
    for(const wchar_t* next:{L" GB",L" TB",L" PB"}){if(v<=1024)break;v/=1024;unit=next;}return localNumber(v)+unit;
}
Text processorSpeed(){
    SYSTEM_INFO si{};GetNativeSystemInfo(&si);std::vector<PROCESSOR_POWER_INFORMATION> p(std::max<DWORD>(1,si.dwNumberOfProcessors));DWORD mhz=0;
    if(CallNtPowerInformation(ProcessorInformation,nullptr,0,p.data(),ULONG(p.size()*sizeof(p[0])))==0)mhz=p[0].CurrentMhz;
    if(!mhz){DWORD n=sizeof(mhz);RegGetValueW(HKEY_LOCAL_MACHINE,ProcessorKey,L"~MHz",RRF_RT_REG_DWORD,nullptr,&mhz,&n);}
    if(!mhz)return {};return mhz<1000?std::to_wstring(mhz)+L" MHz":localNumber(mhz/1000.0)+L" GHz";
}
void showUptime(HWND h){
    ULONGLONG ms=GetTickCount64(),s=ms/1000;DWORD days=DWORD(s/86400);
    SetDlgItemTextW(h,2608,msconfigFormat(days==1?IDS_MSCONFIG_UPTIME_ONE:IDS_MSCONFIG_UPTIME,{days,DWORD_PTR(s/3600%24),DWORD_PTR(s/60%60),DWORD_PTR(s%60)}).c_str());
    SetTimer(h,UptimeTimer,UINT(1000-ms%1000),nullptr);
}
void drawLogo(const DRAWITEMSTRUCT& d){
    constexpr int w=522,ht=96;auto module=GetModuleHandleW(nullptr);COLORREF back=GetSysColor(COLOR_WINDOW),ink=RGB(0,120,212);HIGHCONTRASTW hc{sizeof(hc)};
    if(SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(hc),&hc,0)&&(hc.dwFlags&HCF_HIGHCONTRASTON))ink=GetSysColor(COLOR_WINDOWTEXT);
    if(HBRUSH b=reinterpret_cast<HBRUSH>(SendMessageW(GetParent(d.hwndItem),WM_CTLCOLORSTATIC,WPARAM(d.hDC),LPARAM(d.hwndItem))))FillRect(d.hDC,&d.rcItem,b);else FillRect(d.hDC,&d.rcItem,GetSysColorBrush(COLOR_WINDOW));
    COLORREF seen=GetPixel(d.hDC,d.rcItem.left,d.rcItem.top);if(seen!=CLR_INVALID)back=seen;
    auto r=FindResourceW(module,MAKEINTRESOURCEW(7),RT_RCDATA);auto bits=r?LockResource(LoadResource(module,r)):nullptr;if(!bits)return;
    struct{BITMAPINFOHEADER info;RGBQUAD table[16];}p{};p.info={sizeof(p.info),w,ht,1,4,BI_RLE4,SizeofResource(module,r)};
    for(int i=0;i<16;++i){auto mix=[i](BYTE a,BYTE b){return BYTE(((15-i)*a+i*b+7)/15);};p.table[i]={mix(GetBValue(back),GetBValue(ink)),mix(GetGValue(back),GetGValue(ink)),mix(GetRValue(back),GetRValue(ink)),0};}
    int cx=d.rcItem.right-d.rcItem.left,cy=d.rcItem.bottom-d.rcItem.top;if(cx*ht>cy*w)cx=MulDiv(cy,w,ht);else cy=MulDiv(cx,ht,w);
    SetStretchBltMode(d.hDC,HALFTONE);SetBrushOrgEx(d.hDC,0,0,nullptr);
    StretchDIBits(d.hDC,d.rcItem.left,d.rcItem.top+(d.rcItem.bottom-d.rcItem.top-cy)/2,cx,cy,0,0,w,ht,bits,reinterpret_cast<BITMAPINFO*>(&p),DIB_RGB_COLORS,SRCCOPY);
}
Text readLicence(){
    auto path=version::licensePath(true);if(path.empty())return {};HANDLE f=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);if(f==INVALID_HANDLE_VALUE)return {};
    std::string raw;char b[4096];DWORD n=0;while(raw.size()<4*1024*1024&&ReadFile(f,b,sizeof(b),&n,nullptr)&&n)raw.append(b,n);CloseHandle(f);
    int len=MultiByteToWideChar(CP_UTF8,0,raw.data(),int(raw.size()),nullptr,0);Text t(size_t(len),L'\0'),out;MultiByteToWideChar(CP_UTF8,0,raw.data(),int(raw.size()),t.data(),len);
    out.reserve(t.size()+t.size()/40);for(wchar_t c:t){if(c==L'\r')continue;if(c==L'\n')out+=L'\r';out+=c;}return out;
}
INT_PTR CALLBACK licenceProc(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_INITDIALOG){SendDlgItemMessageW(h,2801,EM_LIMITTEXT,0,0);SetDlgItemTextW(h,2801,reinterpret_cast<const wchar_t*>(l));SetFocus(GetDlgItem(h,IDOK));return FALSE;}
    if(m==WM_COMMAND&&(LOWORD(w)==IDOK||LOWORD(w)==IDCANCEL)){EndDialog(h,LOWORD(w));return TRUE;}
    return FALSE;
}
// msconfig runs elevated: the browser gets the desktop user's token, so neither it nor the HTTP association runs as administrator.
DWORD openHomePage(){
    struct Handle{HANDLE h{};~Handle(){if(h)CloseHandle(h);}};DWORD pid=0;GetWindowThreadProcessId(GetShellWindow(),&pid);if(!pid)return ERROR_NOT_FOUND;
    Handle shell{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid)},token,primary;
    if(!shell.h||!OpenProcessToken(shell.h,TOKEN_DUPLICATE,&token.h)||!DuplicateTokenEx(token.h,TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_ADJUST_DEFAULT|TOKEN_ADJUST_SESSIONID,nullptr,SecurityImpersonation,TokenPrimary,&primary.h))return GetLastError();
    wchar_t sys[MAX_PATH]{};if(!GetSystemDirectoryW(sys,MAX_PATH))return GetLastError();Text program=Text(sys)+L"\\rundll32.exe",command=L"\""+program+L"\" url.dll,FileProtocolHandler "+HomePage;
    STARTUPINFOW si{sizeof(si)};PROCESS_INFORMATION pi{};if(!CreateProcessWithTokenW(primary.h,LOGON_WITH_PROFILE,program.c_str(),command.data(),0,nullptr,sys,&si,&pi))return GetLastError();
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return ERROR_SUCCESS;
}
}
INT_PTR CALLBACK msconfigAboutPage(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_INITDIALOG){
        auto i=version::read();Text stage=i.stage==L"Development"?msconfigText(IDS_MSCONFIG_DEVELOPMENT):i.stageNumber.empty()?i.stage:i.stage+L" "+i.stageNumber;
        auto set=[h](int id,const Text& t){SetDlgItemTextW(h,id,t.c_str());};
        set(2602,i.product);set(2603,msconfigFormat(IDS_MSCONFIG_VERSION_STAGE,{DWORD_PTR(i.display.c_str()),DWORD_PTR(stage.c_str())}));set(2604,i.display);set(2605,i.build);set(2606,stage);
        Text windows=i.nt==L"10.0"&&wcstoul(i.ntBuild.c_str(),nullptr,10)>=22000?Text(L"11"):i.nt==L"10.0"?Text(L"10"):L"NT "+i.nt;
        set(2607,L"Windows "+windows+L" ("+i.ntBuild+L")");
        wchar_t model[96]{};set(2609,GetSystemName(model,std::size(model))?Text(model):hardware(L"HARDWARE\\DESCRIPTION\\System",L"Identifier"));
        auto cpu=hardware(ProcessorKey,L"ProcessorNameString");set(2610,hardware(ProcessorKey,L"VendorIdentifier"));set(2611,cpu.empty()?hardware(ProcessorKey,L"Identifier"):shortProcessor(cpu));set(2612,processorSpeed());set(2613,memorySize());
        LOGFONTW f{};if(GetObjectW(reinterpret_cast<HFONT>(SendMessageW(h,WM_GETFONT,0,0)),sizeof(f),&f)){f.lfWeight=FW_BOLD;if(HFONT bold=CreateFontIndirectW(&f)){SetPropW(h,L"OrosiBold",bold);SendDlgItemMessageW(h,2602,WM_SETFONT,WPARAM(bold),FALSE);}}
        showUptime(h);return TRUE;}
    if(m==WM_TIMER&&w==UptimeTimer){showUptime(h);return TRUE;}
    if(m==WM_DESTROY){KillTimer(h,UptimeTimer);if(HANDLE f=RemovePropW(h,L"OrosiBold"))DeleteObject(HFONT(f));return FALSE;}
    if(m==WM_DRAWITEM&&w==2601){drawLogo(*reinterpret_cast<DRAWITEMSTRUCT*>(l));return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==2615){auto t=readLicence();if(t.empty())MessageBoxW(h,msconfigText(IDS_MSCONFIG_LICENCE_MISSING).c_str(),msconfigText(IDS_MSCONFIG_CAPTION).c_str(),MB_ICONERROR);
        else DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(28),h,licenceProc,LPARAM(t.c_str()));return TRUE;}
    if(m==WM_NOTIFY){auto n=reinterpret_cast<NMHDR*>(l);if(n->idFrom==2614&&(n->code==NM_CLICK||n->code==NM_RETURN)){if(DWORD e=openHomePage())MessageBoxW(h,describe(Failure{HomePage,e,false}).c_str(),msconfigText(IDS_MSCONFIG_CAPTION).c_str(),MB_ICONERROR);return TRUE;}}
    return FALSE;
}
bool reportedAsWorkstation(){
    DWORD v=0,n=sizeof(v);if(RegGetValueW(HKEY_LOCAL_MACHINE,ProductTypeKey,L"ReportAsWorkstation",RRF_RT_REG_DWORD,nullptr,&v,&n)==ERROR_SUCCESS)return v!=0;
    OSVERSIONINFOEXW os{sizeof(os)};os.wProductType=VER_NT_WORKSTATION;return VerifyVersionInfoW(&os,VER_PRODUCT_TYPE,VerSetConditionMask(0,VER_PRODUCT_TYPE,VER_EQUAL))!=FALSE;
}
void reportAsWorkstation(bool on){
    DWORD v=on;DWORD e=RegSetKeyValueW(HKEY_LOCAL_MACHINE,ProductTypeKey,L"ReportAsWorkstation",REG_DWORD,&v,sizeof(v));
    if(e)throw Failure{msconfigText(IDS_MSCONFIG_FAIL_PRODUCT_TYPE),e,false};
}
INT_PTR CALLBACK msconfigLegacyPage(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_INITDIALOG){CheckRadioButton(h,2701,2702,reportedAsWorkstation()?2701:2702);return TRUE;}
    if(m==WM_COMMAND&&HIWORD(w)==BN_CLICKED&&(LOWORD(w)==2701||LOWORD(w)==2702)){PropSheet_Changed(GetParent(h),h);return TRUE;}
    if(m==WM_NOTIFY&&reinterpret_cast<NMHDR*>(l)->code==PSN_APPLY){LONG_PTR result=PSNRET_NOERROR;
        try{bool on=IsDlgButtonChecked(h,2701)==BST_CHECKED;if(on!=reportedAsWorkstation())reportAsWorkstation(on);}
        catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),msconfigText(IDS_MSCONFIG_CAPTION).c_str(),MB_ICONERROR);result=PSNRET_INVALID_NOCHANGEPAGE;}
        SetWindowLongPtrW(h,DWLP_MSGRESULT,result);return TRUE;}
    return FALSE;
}
}
