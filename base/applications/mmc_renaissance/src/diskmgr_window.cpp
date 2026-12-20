// Orosi: the Disk Management window (diskmgmt.msc) with the Windows 11 layout: volume or disk list on top,
// the graphical disk map below with its legend, Action/View menus, context menus per region and the
// Initialize Disk, New Simple Volume, Format, Change Drive Letter and Paths, Shrink, Extend, VHD, Drive Paths
// and Settings dialogs. Language: C++20.
#include "disk_ops.hpp"
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <winioctl.h>
#include <ntddstor.h>
#include <algorithm>
#include <cmath>
namespace orosi {
int showDiskManagement(Target);
namespace {
constexpr ULONGLONG MiB=1024*1024;
enum Id{ListId=100,MapId,ToolId,StatusId,
    CmdRefresh=500,CmdRescan,CmdCreateVhd,CmdAttachVhd,CmdHelp,CmdExit,CmdTopDisk,CmdTopVolume,CmdTopGraph,CmdBotDisk,CmdBotVolume,CmdBotGraph,CmdBotHidden,
    CmdSettings,CmdDrivePaths,CmdCustomize,CmdAbout,
    CmdOpen=540,CmdExplore,CmdActive,CmdLetter,CmdFormat,CmdExtend,CmdShrink,CmdMirror,CmdDelete,CmdProps,CmdNewSimple,CmdNewSpanned,CmdNewStriped,CmdNewMirrored,CmdNewRaid5,
    CmdInit,CmdDynamic,CmdConvertGpt,CmdConvertMbr,CmdOffline,CmdOnline,CmdDiskProps,CmdBack,CmdForward};
Text sizeText(ULONGLONG b){wchar_t s[64];if(b>=1024ull*1024*1024*1024)swprintf(s,64,L"%.2f TB",b/1099511627776.0);else if(b>=1024ull*1024*1024)swprintf(s,64,L"%.2f GB",b/1073741824.0);
    else if(b>=MiB)swprintf(s,64,L"%llu MB",b/MiB);else swprintf(s,64,L"%llu KB",b/1024);return s;}
Text listSize(ULONGLONG b){wchar_t s[64];if(b>=1024ull*1024*1024)swprintf(s,64,L"%.2f GB",b/1073741824.0);else swprintf(s,64,L"%llu MB",b/MiB);return s;}
// One volume or region as the two views show it.
struct Region{DWORD disk=0;ULONGLONG offset=0,length=0;int kind=0;/*0 partition,1 unallocated,2 free space (extended),3 extended container,4 cd-rom*/
    DiskPartition part{};Text volume,label,fs,status;std::vector<wchar_t> letters;ULONGLONG total=0,free=0;bool hasVolume=false,system=false,boot=false,page=false,logical=false;};
struct Disk{DWORD number=0;bool cdrom=false,initialized=false,offline=false,removable=false,system=false;DiskLayout layout{};ULONGLONG size=0;Text letter;bool media=false;std::vector<Region> regions;};
Text name(const Region& r){if(r.kind==1)return L"Unallocated";if(r.kind==2)return L"Free space";Text n=r.label;
    if(!r.letters.empty()){n+=Text(L" (")+r.letters[0]+L":)";}if(n.empty())n=L"(Disk "+std::to_wstring(r.disk)+L" partition "+std::to_wstring(r.part.number)+L")";return n;}
Text volumeOf(const wchar_t* path){wchar_t v[MAX_PATH]{};return GetVolumeNameForVolumeMountPointW(path,v,MAX_PATH)?Text(v):Text{};}
bool pageFileOn(wchar_t letter){wchar_t data[2048]{};DWORD size=sizeof(data);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",L"PagingFiles",RRF_RT_REG_MULTI_SZ,nullptr,data,&size)!=ERROR_SUCCESS)return false;
    wchar_t win[MAX_PATH]{};GetWindowsDirectoryW(win,MAX_PATH);for(const wchar_t* p=data;*p;p+=wcslen(p)+1){wchar_t l=p[0]==L'?'?win[0]:p[0];if(towupper(l)==towupper(letter)&&p[1]==L':')return true;}return false;}
std::vector<Disk> scan(){
    std::vector<Disk> disks;wchar_t win[MAX_PATH]{};GetWindowsDirectoryW(win,MAX_PATH);wchar_t root[4]={win[0],L':',L'\\',0};Text windowsVolume=volumeOf(root);
    // volumes by extent
    struct Vol{Text name;DWORD disk;ULONGLONG offset;};std::vector<Vol> vols;wchar_t vn[MAX_PATH];HANDLE f=FindFirstVolumeW(vn,MAX_PATH);
    if(f!=INVALID_HANDLE_VALUE){do{DWORD d=0;ULONGLONG o=0;if(volumeExtent(vn,d,o))vols.push_back({vn,d,o});}while(FindNextVolumeW(f,vn,MAX_PATH));FindVolumeClose(f);}
    for(DWORD n=0;n<32;++n){wchar_t path[64];swprintf(path,64,L"\\\\.\\PhysicalDrive%lu",n);HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,0,nullptr); // the length query needs read access
        if(h==INVALID_HANDLE_VALUE)h=CreateFileW(path,0,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,0,nullptr);
        if(h==INVALID_HANDLE_VALUE)continue;Disk d;d.number=n;GET_LENGTH_INFORMATION len{};DWORD got=0;if(DeviceIoControl(h,IOCTL_DISK_GET_LENGTH_INFO,nullptr,0,&len,sizeof(len),&got,nullptr))d.size=ULONGLONG(len.Length.QuadPart);
        if(!d.size){DISK_GEOMETRY_EX gx{};if(DeviceIoControl(h,IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,nullptr,0,&gx,sizeof(gx),&got,nullptr))d.size=ULONGLONG(gx.DiskSize.QuadPart);}
        GET_DISK_ATTRIBUTES a{};if(DeviceIoControl(h,IOCTL_DISK_GET_DISK_ATTRIBUTES,nullptr,0,&a,sizeof(a),&got,nullptr))d.offline=(a.Attributes&DISK_ATTRIBUTE_OFFLINE)!=0;
        DISK_GEOMETRY g{};if(DeviceIoControl(h,IOCTL_DISK_GET_DRIVE_GEOMETRY,nullptr,0,&g,sizeof(g),&got,nullptr))d.removable=g.MediaType==RemovableMedia;CloseHandle(h);
        try{d.layout=readDisk(n);d.initialized=d.layout.initialized;}catch(const Failure&){d.initialized=false;}
        d.system=systemDisk(n); // Offline is greyed on it, as on Windows 11
        if(!d.initialized){Region r;r.disk=n;r.kind=1;r.length=d.size;d.regions.push_back(r);disks.push_back(std::move(d));continue;}
        std::vector<Region> parts;
        for(auto& p:d.layout.partitions){Region r;r.disk=n;r.offset=p.offset;r.length=p.length;r.part=p;r.kind=p.container?3:0;r.logical=p.logical;
            if(!p.container)for(auto& v:vols)if(v.disk==n&&v.offset==p.offset){r.volume=v.name;r.hasVolume=true;r.letters=driveLetters(v.name);
                wchar_t label[MAX_PATH+1]{},fs[64]{};if(GetVolumeInformationW(v.name.c_str(),label,MAX_PATH+1,nullptr,nullptr,nullptr,fs,64)){r.label=label;r.fs=fs;
                    ULARGE_INTEGER t{},fr{};if(GetDiskFreeSpaceExW(v.name.c_str(),nullptr,&t,&fr)){r.total=t.QuadPart;r.free=fr.QuadPart;}}
                else r.fs=L"RAW";
                r.boot=!_wcsicmp(v.name.c_str(),windowsVolume.c_str());r.page=!r.letters.empty()&&pageFileOn(r.letters[0]);}
            parts.push_back(std::move(r));}
        for(auto& fr:freeRegions(d.layout)){Region r;r.disk=n;r.offset=fr.offset;r.length=fr.length;r.kind=fr.inExtended?2:1;parts.push_back(r);}
        std::sort(parts.begin(),parts.end(),[](auto& a,auto& b){return a.offset!=b.offset?a.offset<b.offset:a.kind>b.kind;});
        for(auto& r:parts){if(r.kind==0||r.kind==3){r.system=(!d.layout.gpt&&r.part.boot)||partitionKind(d.layout,r.part)==Text(L"EFI System Partition");
            Text kind=partitionKind(d.layout,r.part),flags;auto add=[&](const wchar_t* s){if(!flags.empty())flags+=L", ";flags+=s;};
            if(r.system)add(L"System");if(r.boot)add(L"Boot");if(r.page)add(L"Page File");if(r.boot)add(L"Crash Dump");if(!d.layout.gpt&&r.part.boot)add(L"Active");add(kind.c_str());
            r.status=L"Healthy ("+flags+L")";}}
        d.regions=std::move(parts);disks.push_back(std::move(d));}
    for(DWORD n=0;n<8;++n){wchar_t path[64];swprintf(path,64,L"\\\\.\\CdRom%lu",n);HANDLE h=CreateFileW(path,0,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,0,nullptr);if(h==INVALID_HANDLE_VALUE)continue;
        STORAGE_DEVICE_NUMBER sdn{};DWORD got=0;DeviceIoControl(h,IOCTL_STORAGE_GET_DEVICE_NUMBER,nullptr,0,&sdn,sizeof(sdn),&got,nullptr);CloseHandle(h);Disk d;d.cdrom=true;d.number=n;
        wchar_t drives[256]{};GetLogicalDriveStringsW(255,drives);for(auto p=drives;*p;p+=wcslen(p)+1)if(GetDriveTypeW(p)==DRIVE_CDROM){wchar_t dev[64]{};wchar_t ln[3]={p[0],L':',0};
            if(QueryDosDeviceW(ln,dev,64)&&wcsstr(dev,(L"CdRom"+std::to_wstring(n)).c_str()))d.letter=Text(1,p[0]);}
        d.media=!d.letter.empty()&&GetVolumeInformationW((d.letter+L":\\").c_str(),nullptr,0,nullptr,nullptr,nullptr,nullptr,0);disks.push_back(d);}
    return disks;}
// ---- dialogs ----
Text browseFolder(HWND owner,const wchar_t* title){BROWSEINFOW bi{};bi.hwndOwner=owner;bi.lpszTitle=title;bi.ulFlags=BIF_RETURNONLYFSDIRS|BIF_NEWDIALOGSTYLE;Text out;
    if(auto pidl=SHBrowseForFolderW(&bi)){wchar_t p[MAX_PATH]{};if(SHGetPathFromIDListW(pidl,p))out=p;CoTaskMemFree(pidl);}return out;}
void fillLetters(HWND combo,wchar_t keep=0){SendMessageW(combo,CB_RESETCONTENT,0,0);DWORD used=GetLogicalDrives();int pick=-1;
    for(wchar_t c=L'D';c<=L'Z';++c)if(!(used&(1u<<(c-L'A')))||c==keep){wchar_t s[2]={c,0};int i=int(SendMessageW(combo,CB_ADDSTRING,0,LPARAM(s)));if(pick<0||c==keep)pick=i;}
    SendMessageW(combo,CB_SETCURSEL,pick<0?0:pick,0);}
void fillFs(HWND fs,HWND unit,ULONGLONG size){SendMessageW(fs,CB_RESETCONTENT,0,0);for(auto n:{L"NTFS",L"FAT32",L"exFAT"})if(wcscmp(n,L"FAT32")||size<=32ull*1024*MiB)SendMessageW(fs,CB_ADDSTRING,0,LPARAM(n));
    SendMessageW(fs,CB_SETCURSEL,0,0);SendMessageW(unit,CB_RESETCONTENT,0,0);for(auto n:{L"Default",L"512",L"1024",L"2048",L"4096",L"8192",L"16K",L"32K",L"64K"})SendMessageW(unit,CB_ADDSTRING,0,LPARAM(n));SendMessageW(unit,CB_SETCURSEL,0,0);}
Text comboText(HWND c){int i=int(SendMessageW(c,CB_GETCURSEL,0,0));if(i<0)return {};wchar_t b[64]{};SendMessageW(c,CB_GETLBTEXT,i,LPARAM(b));return b;}
BYTE mbrTypeFor(const Text& fs){return fs==L"FAT32"?0x0C:0x07;}
void formatRoot(const Text& volume,const Text& fs,const Text& label,bool quick,bool compress){
    formatVolumeRoot(volume,fs,label,quick);
    if(compress&&fs==L"NTFS"){HANDLE h=CreateFileW(volume.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(h!=INVALID_HANDLE_VALUE){USHORT c=COMPRESSION_FORMAT_DEFAULT;DWORD n=0;DeviceIoControl(h,FSCTL_SET_COMPRESSION,&c,sizeof(c),nullptr,0,&n,nullptr);CloseHandle(h);}}}
struct NewVolume{Disk* disk;Region region;int step=0;bool done=false;};
void wizardStep(HWND h,NewVolume& s){
    static const int pages[5][24]={{7103},{7110,7111,7112,7113,7114,7115,7116},{7120,7121,7122,7123,7124,7125},{7130,7131,7132,7133,7134,7135,7136,7137,7138,7139,7140},{7150}};
    static const wchar_t* titles[5][2]={{L"Welcome to the New Simple Volume Wizard",L""},{L"Specify Volume Size",L"Choose a volume size that is between the maximum and minimum sizes."},
        {L"Assign Drive Letter or Path",L"For easier access, you can assign a drive letter or drive path to your partition."},{L"Format Partition",L"To store data on this partition, you must format it first."},
        {L"Completing the New Simple Volume Wizard",L""}};
    for(int id=7103;id<=7150;++id){HWND c=GetDlgItem(h,id);if(!c)continue;bool on=false;for(int k:pages[s.step])on|=k==id;ShowWindow(c,on?SW_SHOW:SW_HIDE);}
    SetDlgItemTextW(h,7101,titles[s.step][0]);SetDlgItemTextW(h,7102,titles[s.step][1]);EnableWindow(GetDlgItem(h,7160),s.step>0);SetDlgItemTextW(h,7161,s.step==4?L"Finish":L"&Next >");
    if(s.step==4){wchar_t mb[32]{},label[64]{};GetDlgItemTextW(h,7115,mb,32);GetDlgItemTextW(h,7138,label,64);bool fmt=IsDlgButtonChecked(h,7132)==BST_CHECKED;
        Text letter=IsDlgButtonChecked(h,7120)==BST_CHECKED?comboText(GetDlgItem(h,7121)):IsDlgButtonChecked(h,7122)==BST_CHECKED?Text(L"(folder)"):Text(L"None");
        Text sum=L"You have successfully completed the New Simple Volume Wizard.\n\nYou selected the following settings:\n\nVolume type: Simple Volume\nDisk selected: Disk "+std::to_wstring(s.region.disk)+
            L"\nVolume size: "+mb+L" MB\nDrive letter or path: "+letter+L"\nFile system: "+(fmt?comboText(GetDlgItem(h,7134)):Text(L"None"))+L"\nAllocation unit size: "+(fmt?comboText(GetDlgItem(h,7136)):Text(L"None"))+
            L"\nVolume label: "+(fmt?Text(label):Text(L"None"))+L"\nQuick format: "+(fmt&&IsDlgButtonChecked(h,7139)==BST_CHECKED?L"Yes":L"No")+L"\n\nTo close this wizard, click Finish.";
        SetDlgItemTextW(h,7150,sum.c_str());}
    if(s.step==0)SetDlgItemTextW(h,7103,L"This wizard helps you create a simple volume on a disk.\n\nA simple volume can only be on a single disk.\n\nTo continue, click Next.");}
INT_PTR CALLBACK newVolumeProc(HWND h,UINT m,WPARAM w,LPARAM l){
    auto s=reinterpret_cast<NewVolume*>(GetWindowLongPtrW(h,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<NewVolume*>(l);ULONGLONG max=s->region.length/MiB;
        SendDlgItemMessageW(h,7116,UDM_SETRANGE32,8,LPARAM(max));SendDlgItemMessageW(h,7116,UDM_SETPOS32,0,LPARAM(max));
        SetDlgItemTextW(h,7111,std::to_wstring(max).c_str());SetDlgItemTextW(h,7113,L"8");CheckRadioButton(h,7120,7125,7120);fillLetters(GetDlgItem(h,7121));
        CheckRadioButton(h,7131,7132,7132);fillFs(GetDlgItem(h,7134),GetDlgItem(h,7136),s->region.length);SetDlgItemTextW(h,7138,L"New Volume");CheckDlgButton(h,7139,BST_CHECKED);
        HFONT bold=CreateFontW(-MulDiv(9,GetDeviceCaps(GetDC(h),LOGPIXELSY),72),0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,0,0,L"Segoe UI");SendDlgItemMessageW(h,7101,WM_SETFONT,WPARAM(bold),FALSE);
        wizardStep(h,*s);return TRUE;}
    if(m==WM_CTLCOLORSTATIC){HWND c=HWND(l);int id=GetDlgCtrlID(c);if(id==7100||id==7101||id==7102){SetBkColor(HDC(w),GetSysColor(COLOR_WINDOW));return INT_PTR(GetSysColorBrush(COLOR_WINDOW));}return FALSE;}
    if(m!=WM_COMMAND)return FALSE;int id=LOWORD(w);
    if(id==7124){Text f=browseFolder(h,L"Select an empty NTFS folder");if(!f.empty())SetDlgItemTextW(h,7123,f.c_str());return TRUE;}
    if(id==7160&&s->step>0){--s->step;wizardStep(h,*s);return TRUE;}
    if(id==7161&&s->step<4){++s->step;wizardStep(h,*s);return TRUE;}
    if(id==7161&&s->step==4){BOOL ok=FALSE;UINT mb=GetDlgItemInt(h,7115,&ok,FALSE);if(!ok||mb<8||mb>s->region.length/MiB){MessageBoxW(h,L"The size is not valid.",L"New Simple Volume Wizard",MB_ICONWARNING);return TRUE;}
        bool fmt=IsDlgButtonChecked(h,7132)==BST_CHECKED;Text fs=comboText(GetDlgItem(h,7134));wchar_t label[64]{};GetDlgItemTextW(h,7138,label,64);
        HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));
        try{ULONGLONG off=s->region.offset;createVolumePartition(s->region.disk,off,ULONGLONG(mb)*MiB,mbrTypeFor(fs));
            ULONGLONG at=off;for(auto& p:readDisk(s->region.disk).partitions)if(!p.container&&p.offset>=off&&p.offset<off+ULONGLONG(mb)*MiB){at=p.offset;if(p.length>16*MiB)break;}
            Text vol=partitionVolume(s->region.disk,at,15000);
            if(fmt)formatRoot(vol,fs,label,IsDlgButtonChecked(h,7139)==BST_CHECKED,IsDlgButtonChecked(h,7140)==BST_CHECKED);
            if(IsDlgButtonChecked(h,7120)==BST_CHECKED){Text c=comboText(GetDlgItem(h,7121));if(!c.empty())assignDriveLetter(vol,c[0]);}
            else if(IsDlgButtonChecked(h,7122)==BST_CHECKED){wchar_t dir[MAX_PATH]{};GetDlgItemTextW(h,7123,dir,MAX_PATH);Text mp=dir;if(!mp.empty()&&mp.back()!=L'\\')mp+=L'\\';
                wincheck(SetVolumeMountPointW(mp.c_str(),vol.c_str())!=FALSE,L"Mount in folder");}
            s->done=true;}
        catch(const Failure& f){SetCursor(old);MessageBoxW(h,describe(f).c_str(),L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}
        SetCursor(old);EndDialog(h,IDOK);return TRUE;}
    if(id==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}
    return FALSE;}
struct FormatState{Region r;bool done=false;};
INT_PTR CALLBACK formatProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<FormatState*>(GetWindowLongPtrW(h,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<FormatState*>(l);Text t=L"Format "+(s->r.letters.empty()?name(s->r):Text(1,s->r.letters[0])+L":");SetWindowTextW(h,t.c_str());
        SetDlgItemTextW(h,7201,s->r.label.empty()?L"New Volume":s->r.label.c_str());fillFs(GetDlgItem(h,7202),GetDlgItem(h,7203),s->r.length);CheckDlgButton(h,7204,BST_CHECKED);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDOK){if(MessageBoxW(h,L"Formatting this volume will erase all data on it. Back up any data you want to keep before formatting. Do you want to continue?",L"Format",MB_OKCANCEL|MB_ICONWARNING)!=IDOK)return TRUE;
        wchar_t label[64]{};GetDlgItemTextW(h,7201,label,64);HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));
        try{formatRoot(s->r.volume,comboText(GetDlgItem(h,7202)),label,IsDlgButtonChecked(h,7204)==BST_CHECKED,IsDlgButtonChecked(h,7205)==BST_CHECKED);s->done=true;}
        catch(const Failure& f){SetCursor(old);MessageBoxW(h,describe(f).c_str(),L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}SetCursor(old);EndDialog(h,IDOK);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}return FALSE;}
struct LetterState{Region r;wchar_t current=0;bool change=false;Text pick;};
INT_PTR CALLBACK addLetterProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<LetterState*>(GetWindowLongPtrW(h,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<LetterState*>(l);SetWindowTextW(h,s->change?L"Change Drive Letter or Path":L"Add Drive Letter or Path");
        fillLetters(GetDlgItem(h,7402),s->current);CheckRadioButton(h,7401,7403,7401);if(s->change){for(int id:{7403,7404,7405})EnableWindow(GetDlgItem(h,id),FALSE);}return TRUE;}
    if(m==WM_COMMAND){int id=LOWORD(w);if(id==7405){Text f=browseFolder(h,L"Select an empty NTFS folder");if(!f.empty())SetDlgItemTextW(h,7404,f.c_str());return TRUE;}
        if(id==IDOK){if(IsDlgButtonChecked(h,7401)==BST_CHECKED)s->pick=comboText(GetDlgItem(h,7402));else{wchar_t d[MAX_PATH]{};GetDlgItemTextW(h,7404,d,MAX_PATH);s->pick=d;}EndDialog(h,IDOK);return TRUE;}
        if(id==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}}return FALSE;}
std::vector<Text> mountPaths(const Text& volume){std::vector<Text> out;DWORD n=0;GetVolumePathNamesForVolumeNameW(volume.c_str(),nullptr,0,&n);std::vector<wchar_t> b(n>2?n:2);
    if(n>2&&GetVolumePathNamesForVolumeNameW(volume.c_str(),b.data(),DWORD(b.size()),&n))for(auto p=b.data();*p;p+=wcslen(p)+1)out.push_back(p);return out;}
INT_PTR CALLBACK lettersProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<LetterState*>(GetWindowLongPtrW(h,DWLP_USER));
    auto reload=[&]{SendDlgItemMessageW(h,7301,LB_RESETCONTENT,0,0);for(auto& p:mountPaths(s->r.volume)){Text t=p.size()==3?p.substr(0,2):p;SendDlgItemMessageW(h,7301,LB_ADDSTRING,0,LPARAM(t.c_str()));}
        SendDlgItemMessageW(h,7301,LB_SETCURSEL,0,0);bool any=SendDlgItemMessageW(h,7301,LB_GETCOUNT,0,0)>0;EnableWindow(GetDlgItem(h,7303),any);EnableWindow(GetDlgItem(h,7304),any);};
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<LetterState*>(l);Text t=L"Change Drive Letter and Paths for "+(s->r.letters.empty()?Text{}:Text(1,s->r.letters[0])+L": ")+L"("+(s->r.label.empty()?Text(L"Local Disk"):s->r.label)+L")";
        SetWindowTextW(h,t.c_str());reload();return TRUE;}
    if(m!=WM_COMMAND)return FALSE;int id=LOWORD(w);
    try{if(id==7302||id==7303){LetterState sub=*s;sub.change=id==7303;int sel=int(SendDlgItemMessageW(h,7301,LB_GETCURSEL,0,0));wchar_t cur[MAX_PATH]{};if(sel>=0)SendDlgItemMessageW(h,7301,LB_GETTEXT,sel,LPARAM(cur));
            sub.current=cur[1]==L':'&&!cur[2]?cur[0]:0;if(DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(74),h,addLetterProc,LPARAM(&sub))!=IDOK||sub.pick.empty())return TRUE;
            if(sub.pick.size()==1){if(sub.change&&sub.current&&sub.current!=sub.pick[0]&&MessageBoxW(h,L"Some programs that rely on drive letters might not run correctly. Do you want to continue?",L"Disk Management",MB_YESNO|MB_ICONWARNING)!=IDYES)return TRUE;
                assignDriveLetter(s->r.volume,sub.pick[0]);}
            else{Text mp=sub.pick;if(mp.back()!=L'\\')mp+=L'\\';wincheck(SetVolumeMountPointW(mp.c_str(),s->r.volume.c_str())!=FALSE,L"Mount in folder");}reload();return TRUE;}
        if(id==7304){int sel=int(SendDlgItemMessageW(h,7301,LB_GETCURSEL,0,0));if(sel<0)return TRUE;wchar_t cur[MAX_PATH]{};SendDlgItemMessageW(h,7301,LB_GETTEXT,sel,LPARAM(cur));
            if(MessageBoxW(h,L"Some programs that rely on drive letters might not run correctly. Are you sure you want to remove this drive letter?",L"Disk Management",MB_YESNO|MB_ICONWARNING)!=IDYES)return TRUE;
            if(cur[1]==L':'&&!cur[2])removeDriveLetter(cur[0]);else{Text mp=cur;if(mp.back()!=L'\\')mp+=L'\\';wincheck(DeleteVolumeMountPointW(mp.c_str())!=FALSE,L"Remove drive path");}reload();return TRUE;}}
    catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Disk Management",MB_ICONERROR);return TRUE;}
    if(id==IDOK||id==IDCANCEL){EndDialog(h,id);return TRUE;}return FALSE;}
struct SizeState{Region r;ULONGLONG max=0;bool done=false;};
INT_PTR CALLBACK shrinkProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<SizeState*>(GetWindowLongPtrW(h,DWLP_USER));
    auto update=[&]{BOOL ok=FALSE;UINT v=GetDlgItemInt(h,7503,&ok,FALSE);SetDlgItemInt(h,7505,UINT(s->r.length/MiB-(ok?v:0)),FALSE);};
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<SizeState*>(l);Text t=L"Shrink "+(s->r.letters.empty()?name(s->r):Text(1,s->r.letters[0])+L":");SetWindowTextW(h,t.c_str());
        SetDlgItemInt(h,7501,UINT(s->r.length/MiB),FALSE);SetDlgItemInt(h,7502,UINT(s->max/MiB),FALSE);SendDlgItemMessageW(h,7504,UDM_SETRANGE32,0,LPARAM(s->max/MiB));
        SendDlgItemMessageW(h,7504,UDM_SETPOS32,0,LPARAM(s->max/MiB));update();return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==7503&&HIWORD(w)==EN_CHANGE){update();return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDOK){BOOL ok=FALSE;UINT v=GetDlgItemInt(h,7503,&ok,FALSE);if(!ok||!v||ULONGLONG(v)*MiB>s->max){MessageBoxW(h,L"The amount of space to shrink is not valid.",L"Shrink",MB_ICONWARNING);return TRUE;}
        HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));try{shrinkVolume(s->r.volume,ULONGLONG(v)*MiB);s->done=true;}catch(const Failure& f){SetCursor(old);MessageBoxW(h,describe(f).c_str(),L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}
        SetCursor(old);EndDialog(h,IDOK);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}return FALSE;}
INT_PTR CALLBACK extendProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<SizeState*>(GetWindowLongPtrW(h,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<SizeState*>(l);SetDlgItemInt(h,7601,UINT(s->r.length/MiB),FALSE);SetDlgItemInt(h,7602,UINT(s->max/MiB),FALSE);
        SendDlgItemMessageW(h,7604,UDM_SETRANGE32,1,LPARAM(s->max/MiB));SendDlgItemMessageW(h,7604,UDM_SETPOS32,0,LPARAM(s->max/MiB));return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDOK){BOOL ok=FALSE;UINT v=GetDlgItemInt(h,7603,&ok,FALSE);if(!ok||!v||ULONGLONG(v)*MiB>s->max){MessageBoxW(h,L"The amount of space is not valid.",L"Extend Volume Wizard",MB_ICONWARNING);return TRUE;}
        HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));try{extendVolume(s->r.volume,ULONGLONG(v)*MiB);s->done=true;}catch(const Failure& f){SetCursor(old);MessageBoxW(h,describe(f).c_str(),L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}
        SetCursor(old);EndDialog(h,IDOK);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}return FALSE;}
struct InitState{std::vector<DWORD> disks;std::vector<bool> chosen;bool gpt=false;bool done=false;};
INT_PTR CALLBACK initProc(HWND h,UINT m,WPARAM w,LPARAM l){auto s=reinterpret_cast<InitState*>(GetWindowLongPtrW(h,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,l);s=reinterpret_cast<InitState*>(l);HWND list=GetDlgItem(h,7001);ListView_SetExtendedListViewStyle(list,LVS_EX_CHECKBOXES|LVS_EX_FULLROWSELECT);
        LVCOLUMNW c{LVCF_WIDTH};c.cx=MulDiv(300,GetDpiForWindow(h),96);ListView_InsertColumn(list,0,&c);for(size_t i=0;i<s->disks.size();++i){Text t=L"Disk "+std::to_wstring(s->disks[i]);LVITEMW it{LVIF_TEXT};it.iItem=int(i);it.pszText=t.data();
            ListView_InsertItem(list,&it);ListView_SetCheckState(list,int(i),TRUE);}CheckRadioButton(h,7002,7003,7002);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDOK){s->gpt=IsDlgButtonChecked(h,7003)==BST_CHECKED;s->chosen.clear();for(size_t i=0;i<s->disks.size();++i)s->chosen.push_back(ListView_GetCheckState(GetDlgItem(h,7001),int(i))!=FALSE);
        HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));try{for(size_t i=0;i<s->disks.size();++i)if(s->chosen[i])initializeDisk(s->disks[i],s->gpt);s->done=true;}
        catch(const Failure& f){SetCursor(old);MessageBoxW(h,describe(f).c_str(),L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}SetCursor(old);EndDialog(h,IDOK);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}return FALSE;}
INT_PTR CALLBACK vhdProc(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_INITDIALOG){if(GetDlgItem(h,7704)){for(auto u:{L"MB",L"GB",L"TB"})SendDlgItemMessageW(h,7704,CB_ADDSTRING,0,LPARAM(u));SendDlgItemMessageW(h,7704,CB_SETCURSEL,0,0);CheckRadioButton(h,7705,7706,7705);CheckRadioButton(h,7707,7708,7707);}return TRUE;}
    if(m==WM_COMMAND){int id=LOWORD(w);
        if(id==7702||id==7802){wchar_t path[MAX_PATH]{};OPENFILENAMEW of{sizeof(of)};of.hwndOwner=h;of.lpstrFilter=L"Virtual Disk files (*.vhd;*.vhdx)\0*.vhd;*.vhdx\0";of.lpstrFile=path;of.nMaxFile=MAX_PATH;of.lpstrDefExt=L"vhd";
            if(id==7702?GetSaveFileNameW(&of):GetOpenFileNameW(&of))SetDlgItemTextW(h,id-1,path);return TRUE;}
        if(id==IDOK){MessageBoxW(h,L"The virtual disk service is not available on this computer, so virtual hard disks cannot be created or attached.",L"Virtual Disk Manager",MB_ICONERROR);return TRUE;}
        if(id==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}}return FALSE;}
INT_PTR CALLBACK drivePathsProc(HWND h,UINT m,WPARAM w,LPARAM l){
    auto reload=[&]{HWND list=GetDlgItem(h,7901);ListView_DeleteAllItems(list);int row=0;wchar_t vn[MAX_PATH];HANDLE f=FindFirstVolumeW(vn,MAX_PATH);
        if(f!=INVALID_HANDLE_VALUE){do for(auto& p:mountPaths(vn))if(p.size()>3){wchar_t label[MAX_PATH]{};GetVolumeInformationW(vn,label,MAX_PATH,nullptr,nullptr,nullptr,nullptr,0);
                LVITEMW it{LVIF_TEXT};it.iItem=row;it.pszText=const_cast<LPWSTR>(p.c_str());ListView_InsertItem(list,&it);ListView_SetItemText(list,row,1,label);++row;}while(FindNextVolumeW(f,vn,MAX_PATH));FindVolumeClose(f);}};
    if(m==WM_INITDIALOG){HWND list=GetDlgItem(h,7901);ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT);LVCOLUMNW c{LVCF_TEXT|LVCF_WIDTH};c.pszText=const_cast<LPWSTR>(L"Drive Path");c.cx=230;
        ListView_InsertColumn(list,0,&c);c.pszText=const_cast<LPWSTR>(L"Volume");c.cx=120;ListView_InsertColumn(list,1,&c);reload();return TRUE;}
    if(m==WM_COMMAND&&LOWORD(w)==7902){int i=ListView_GetNextItem(GetDlgItem(h,7901),-1,LVNI_SELECTED);if(i<0)return TRUE;wchar_t p[MAX_PATH]{};ListView_GetItemText(GetDlgItem(h,7901),i,0,p,MAX_PATH);
        if(MessageBoxW(h,(Text(L"Remove the drive path ")+p+L"?").c_str(),L"Drive Paths",MB_YESNO|MB_ICONWARNING)==IDYES&&!DeleteVolumeMountPointW(p))MessageBoxW(h,L"The drive path could not be removed.",L"Drive Paths",MB_ICONERROR);reload();return TRUE;}
    if(m==WM_COMMAND&&(LOWORD(w)==IDOK||LOWORD(w)==IDCANCEL)){EndDialog(h,IDOK);return TRUE;}return FALSE;}
// Colors of the disk regions (View > Settings), kept per user.
const wchar_t* regionNames[]={L"Unallocated",L"Primary partition",L"Extended partition",L"Free space",L"Logical drive"};
COLORREF defaults[]={RGB(0,0,0),RGB(0,0,128),RGB(0,128,0),RGB(128,255,128),RGB(0,0,255)};
COLORREF colors[5]={RGB(0,0,0),RGB(0,0,128),RGB(0,128,0),RGB(128,255,128),RGB(0,0,255)};
void loadColors(){DWORD n=sizeof(colors);RegGetValueW(HKEY_CURRENT_USER,L"Software\\Orosi\\DiskManagement",L"Colors",RRF_RT_REG_BINARY,nullptr,colors,&n);}
void saveColors(){HKEY k{};if(RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\Orosi\\DiskManagement",0,nullptr,0,KEY_WRITE,nullptr,&k,nullptr)==ERROR_SUCCESS){RegSetValueExW(k,L"Colors",0,REG_BINARY,reinterpret_cast<BYTE*>(colors),sizeof(colors));RegCloseKey(k);}}
INT_PTR CALLBACK settingsProc(HWND h,UINT m,WPARAM w,LPARAM l){static COLORREF work[5];static COLORREF custom[16];static HBRUSH swatch;
    auto sel=[&]{int i=int(SendDlgItemMessageW(h,8001,LB_GETCURSEL,0,0));return i<0?0:i;};
    if(m==WM_INITDIALOG){memcpy(work,colors,sizeof(work));for(auto n:regionNames)SendDlgItemMessageW(h,8001,LB_ADDSTRING,0,LPARAM(n));SendDlgItemMessageW(h,8001,LB_SETCURSEL,0,0);return TRUE;}
    if(m==WM_CTLCOLORSTATIC&&GetDlgCtrlID(HWND(l))==8002){if(swatch)DeleteObject(swatch);swatch=CreateSolidBrush(work[sel()]);return INT_PTR(swatch);}
    if(m==WM_COMMAND){int id=LOWORD(w);if(id==8001&&HIWORD(w)==LBN_SELCHANGE){InvalidateRect(GetDlgItem(h,8002),nullptr,TRUE);return TRUE;}
        if(id==8003){CHOOSECOLORW cc{sizeof(cc)};cc.hwndOwner=h;cc.rgbResult=work[sel()];cc.lpCustColors=custom;cc.Flags=CC_RGBINIT|CC_FULLOPEN;if(ChooseColorW(&cc)){work[sel()]=cc.rgbResult;InvalidateRect(GetDlgItem(h,8002),nullptr,TRUE);}return TRUE;}
        if(id==8004){memcpy(work,defaults,sizeof(work));InvalidateRect(GetDlgItem(h,8002),nullptr,TRUE);return TRUE;}
        if(id==IDOK){memcpy(colors,work,sizeof(colors));saveColors();EndDialog(h,IDOK);return TRUE;}if(id==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}}
    if(m==WM_DESTROY&&swatch){DeleteObject(swatch);swatch=nullptr;}return FALSE;}
struct Parts{bool t,s;};
INT_PTR CALLBACK customizeProc(HWND d,UINT m,WPARAM w,LPARAM l){auto p=reinterpret_cast<Parts*>(GetWindowLongPtrW(d,DWLP_USER));
    if(m==WM_INITDIALOG){SetWindowLongPtrW(d,DWLP_USER,l);p=reinterpret_cast<Parts*>(l);for(int i:{8102,8107,8108})CheckDlgButton(d,i,BST_CHECKED);
        CheckDlgButton(d,8103,p->t?BST_CHECKED:BST_UNCHECKED);CheckDlgButton(d,8104,p->s?BST_CHECKED:BST_UNCHECKED);return TRUE;}
    if(m==WM_COMMAND&&(LOWORD(w)==IDOK||LOWORD(w)==IDCANCEL)){p->t=IsDlgButtonChecked(d,8103)==BST_CHECKED;p->s=IsDlgButtonChecked(d,8104)==BST_CHECKED;EndDialog(d,IDOK);return TRUE;}return FALSE;}
// ---- the window ----
class Window{
public:
    explicit Window(Target t):target(std::move(t)){}
    HWND h{};
    static LRESULT CALLBACK proc(HWND hwnd,UINT msg,WPARAM w,LPARAM l){
        auto self=reinterpret_cast<Window*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
        if(msg==WM_NCCREATE){self=static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);self->h=hwnd;SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));}
        if(!self)return DefWindowProcW(hwnd,msg,w,l);
        try{return self->dispatch(msg,w,l);}
        catch(const Failure& f){MessageBoxW(hwnd,describe(f).c_str(),L"Disk Management",MB_ICONERROR);}catch(...){MessageBoxW(hwnd,L"The operation could not complete.",L"Disk Management",MB_ICONERROR);}
        return msg==WM_CREATE?-1:0;}
    static LRESULT CALLBACK mapProc(HWND m,UINT msg,WPARAM w,LPARAM l){auto self=reinterpret_cast<Window*>(GetWindowLongPtrW(m,GWLP_USERDATA));
        if(msg==WM_NCCREATE){self=static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);SetWindowLongPtrW(m,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));}
        return self?self->map(m,msg,w,l):DefWindowProcW(m,msg,w,l);}
private:
    Target target;HWND list{},mapWnd{},tool{},status{};HFONT font{},bold{};HICON diskIcon{},cdIcon{};std::vector<Disk> disks;int top=1,bottom=2;/*0 disk list,1 volume list,2 graphical,3 hidden*/
    int selDisk=-1,selRegion=-1,scroll=0,splitY=0;bool dragging=false,showToolbar=true,showStatus=true;
    struct Rows{int disk,region;};std::vector<Rows> rows;
    int px(int n){return MulDiv(n,int(GetDpiForWindow(h)),96);}
    HMENU menus(){HMENU bar=CreateMenu(),file=CreatePopupMenu(),action=CreatePopupMenu(),view=CreatePopupMenu(),help=CreatePopupMenu(),topM=CreatePopupMenu(),botM=CreatePopupMenu();
        AppendMenuW(file,MF_STRING,CmdExit,L"E&xit");
        AppendMenuW(topM,MF_STRING,CmdTopDisk,L"&Disk List");AppendMenuW(topM,MF_STRING,CmdTopVolume,L"&Volume List");AppendMenuW(topM,MF_STRING,CmdTopGraph,L"&Graphical View");
        AppendMenuW(botM,MF_STRING,CmdBotDisk,L"&Disk List");AppendMenuW(botM,MF_STRING,CmdBotVolume,L"&Volume List");AppendMenuW(botM,MF_STRING,CmdBotGraph,L"&Graphical View");AppendMenuW(botM,MF_STRING,CmdBotHidden,L"&Hidden");
        AppendMenuW(view,MF_POPUP,UINT_PTR(topM),L"&Top");AppendMenuW(view,MF_POPUP,UINT_PTR(botM),L"&Bottom");AppendMenuW(view,MF_STRING,CmdSettings,L"&Settings...");AppendMenuW(view,MF_STRING,CmdDrivePaths,L"&Drive Paths...");
        AppendMenuW(view,MF_SEPARATOR,0,nullptr);AppendMenuW(view,MF_STRING,CmdCustomize,L"C&ustomize...");
        AppendMenuW(help,MF_STRING,CmdHelp,L"&Help Topics");AppendMenuW(help,MF_SEPARATOR,0,nullptr);AppendMenuW(help,MF_STRING,CmdAbout,L"&About Disk Management");
        AppendMenuW(bar,MF_POPUP,UINT_PTR(file),L"&File");AppendMenuW(bar,MF_POPUP,UINT_PTR(action),L"&Action");AppendMenuW(bar,MF_POPUP,UINT_PTR(view),L"&View");AppendMenuW(bar,MF_POPUP,UINT_PTR(help),L"&Help");return bar;}
    const Disk* disk(){return selDisk>=0&&size_t(selDisk)<disks.size()?&disks[size_t(selDisk)]:nullptr;}
    const Region* region(){auto d=disk();return d&&selRegion>=0&&size_t(selRegion)<d->regions.size()?&d->regions[size_t(selRegion)]:nullptr;}
    bool local()const{return target.machine.empty();}
    // The menu of the selection: a volume, unallocated space, a disk header (selRegion -1)
    void fillContext(HMENU m){auto d=disk();auto r=region();auto add=[&](int id,const wchar_t* t,bool on){AppendMenuW(m,MF_STRING|(on&&local()?0:MF_GRAYED),id,t);};auto sep=[&]{AppendMenuW(m,MF_SEPARATOR,0,nullptr);};
        if(!d)return;
        if(d->cdrom){add(CmdOpen,L"&Open",d->media);add(CmdExplore,L"&Explore",d->media);sep();add(CmdLetter,L"Change Drive Letter and &Paths...",!d->letter.empty());sep();add(CmdDiskProps,L"P&roperties",true);sep();add(CmdHelp,L"&Help",true);return;}
        if(!r){add(CmdNewSpanned,L"New Spa&nned Volume...",false);add(CmdNewStriped,L"New S&triped Volume...",false);add(CmdNewMirrored,L"New &Mirrored Volume...",false);add(CmdNewRaid5,L"New RAID-&5 Volume...",false);sep();
            if(!d->initialized)add(CmdInit,L"&Initialize Disk",true);
            else{add(CmdDynamic,L"Convert to &Dynamic Disk...",false);bool empty=true;for(auto& x:d->regions)if((x.kind==0&&!(d->layout.gpt&&partitionKind(d->layout,x.part)==Text(L"Microsoft Reserved Partition")))||x.kind==3)empty=false;
                if(d->layout.gpt)add(CmdConvertMbr,L"Convert to &MBR Disk",empty);else add(CmdConvertGpt,L"Convert to &GPT Disk",empty);}
            sep();if(d->offline)add(CmdOnline,L"&Online",true);else add(CmdOffline,L"O&ffline",!d->system);sep();add(CmdDiskProps,L"P&roperties",true);sep();add(CmdHelp,L"&Help",true);return;}
        if(r->kind==1||r->kind==2){add(CmdNewSimple,L"New &Simple Volume...",d->initialized&&!d->offline);add(CmdNewSpanned,L"New Spa&nned Volume...",false);add(CmdNewStriped,L"New S&triped Volume...",false);
            add(CmdNewMirrored,L"New &Mirrored Volume...",false);add(CmdNewRaid5,L"New RAID-&5 Volume...",false);sep();add(CmdDiskProps,L"P&roperties",true);sep();add(CmdHelp,L"&Help",true);return;}
        if(r->kind==3){add(CmdDelete,L"&Delete Partition...",true);sep();add(CmdHelp,L"&Help",true);return;}
        if(d->layout.gpt&&partitionKind(d->layout,r->part)!=Text(L"Basic Data Partition")){add(CmdHelp,L"&Help",true);return;} // EFI System, Reserved, Recovery: Help only
        bool letter=!r->letters.empty();add(CmdOpen,L"&Open",letter);add(CmdExplore,L"&Explore",letter);sep();
        add(CmdActive,L"&Mark Partition as Active",!d->layout.gpt&&!r->logical&&!r->part.boot);add(CmdLetter,L"Change Drive Letter and &Paths...",r->hasVolume&&!r->boot);
        add(CmdFormat,L"&Format...",r->hasVolume&&!r->boot&&!r->system);sep();
        bool ntfs=r->fs==L"NTFS"||r->fs==L"RAW";add(CmdExtend,L"E&xtend Volume...",r->hasVolume&&ntfs&&maxExtendSafe(*r)>0);add(CmdShrink,L"Shrin&k Volume...",r->hasVolume&&r->fs==L"NTFS");
        add(CmdMirror,L"Add M&irror...",false);add(CmdDelete,L"&Delete Volume...",!r->boot&&!r->system&&!r->page);sep();add(CmdProps,L"P&roperties",true);sep();add(CmdHelp,L"&Help",true);}
    static ULONGLONG maxExtendSafe(const Region& r){try{return maxExtend(r.disk,r.offset);}catch(const Failure&){return 0;}}
    void fillAction(HMENU m){while(GetMenuItemCount(m)>0)DeleteMenu(m,0,MF_BYPOSITION);
        AppendMenuW(m,MF_STRING,CmdRefresh,L"Re&fresh");AppendMenuW(m,MF_STRING|(local()?0:MF_GRAYED),CmdRescan,L"Rescan D&isks");AppendMenuW(m,MF_STRING|(local()?0:MF_GRAYED),CmdCreateVhd,L"Create &VHD");
        AppendMenuW(m,MF_STRING|(local()?0:MF_GRAYED),CmdAttachVhd,L"Attac&h VHD");HMENU all=CreatePopupMenu();fillContext(all);AppendMenuW(m,MF_POPUP|(GetMenuItemCount(all)?0:MF_GRAYED),UINT_PTR(all),L"&All Tasks");
        AppendMenuW(m,MF_SEPARATOR,0,nullptr);AppendMenuW(m,MF_STRING,CmdHelp,L"&Help");}
    void init(){loadColors();SetMenu(h,menus());
        tool=CreateWindowExW(0,TOOLBARCLASSNAMEW,nullptr,WS_CHILD|WS_VISIBLE|TBSTYLE_FLAT|TBSTYLE_TOOLTIPS|CCS_TOP|CCS_NODIVIDER,0,0,0,0,h,HMENU(INT_PTR(ToolId)),nullptr,nullptr);
        SendMessageW(tool,TB_BUTTONSTRUCTSIZE,sizeof(TBBUTTON),0);SendMessageW(tool,TB_SETMAXTEXTROWS,0,0);TBADDBITMAP std{HINST_COMMCTRL,IDB_STD_SMALL_COLOR},hist{HINST_COMMCTRL,IDB_HIST_SMALL_COLOR};
        int s=int(SendMessageW(tool,TB_ADDBITMAP,0,LPARAM(&std))),hh=int(SendMessageW(tool,TB_ADDBITMAP,0,LPARAM(&hist)));
        TBBUTTON b[]={{hh+HIST_BACK,CmdBack,0,BTNS_BUTTON,{},0,INT_PTR(L"Back")},{hh+HIST_FORWARD,CmdForward,0,BTNS_BUTTON,{},0,INT_PTR(L"Forward")},{0,0,0,BTNS_SEP},
            {s+STD_HELP,CmdHelp,TBSTATE_ENABLED,BTNS_BUTTON,{},0,INT_PTR(L"Help")},{0,0,0,BTNS_SEP},{s+STD_FILEOPEN,CmdOpen,0,BTNS_BUTTON,{},0,INT_PTR(L"Open")},
            {s+STD_DELETE,CmdDelete,0,BTNS_BUTTON,{},0,INT_PTR(L"Delete")},{s+STD_PROPERTIES,CmdProps,0,BTNS_BUTTON,{},0,INT_PTR(L"Properties")},{s+STD_FIND,CmdRescan,TBSTATE_ENABLED,BTNS_BUTTON,{},0,INT_PTR(L"Rescan Disks")}};
        SendMessageW(tool,TB_ADDBUTTONS,std::size(b),LPARAM(b));
        status=CreateWindowExW(0,STATUSCLASSNAMEW,nullptr,WS_CHILD|WS_VISIBLE|SBARS_SIZEGRIP,0,0,0,0,h,HMENU(INT_PTR(StatusId)),nullptr,nullptr);
        list=CreateWindowExW(0,WC_LISTVIEWW,L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS,0,0,1,1,h,HMENU(INT_PTR(ListId)),nullptr,nullptr);
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);SetWindowTheme(list,L"Explorer",nullptr);
        // the system's stock drive icons in the list and the disk headers, as on Windows 11
        {HIMAGELIST il=ImageList_Create(GetSystemMetrics(SM_CXSMICON),GetSystemMetrics(SM_CYSMICON),ILC_COLOR32|ILC_MASK,2,0);
            for(auto [id,keep]:{std::pair{SIID_DRIVEFIXED,&diskIcon},std::pair{SIID_DRIVECD,&cdIcon}}){SHSTOCKICONINFO si{sizeof(si)};
                if(SUCCEEDED(SHGetStockIconInfo(id,SHGSI_ICON|SHGSI_SMALLICON,&si))){ImageList_AddIcon(il,si.hIcon);*keep=si.hIcon;}}
            ListView_SetImageList(list,il,LVSIL_SMALL);}
        WNDCLASSW wc{};wc.lpfnWndProc=mapProc;wc.hInstance=GetModuleHandleW(nullptr);wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.lpszClassName=L"Orosi.DiskMap";wc.style=CS_DBLCLKS|CS_HREDRAW|CS_VREDRAW;RegisterClassW(&wc);
        mapWnd=CreateWindowExW(0,L"Orosi.DiskMap",L"",WS_CHILD|WS_VISIBLE|WS_VSCROLL|WS_TABSTOP,0,0,1,1,h,HMENU(INT_PTR(MapId)),nullptr,this);
        NONCLIENTMETRICSW m{sizeof(m)};SystemParametersInfoW(SPI_GETNONCLIENTMETRICS,sizeof(m),&m,0);font=CreateFontIndirectW(&m.lfMessageFont);m.lfMessageFont.lfWeight=FW_BOLD;bold=CreateFontIndirectW(&m.lfMessageFont);
        SendMessageW(list,WM_SETFONT,WPARAM(font),TRUE);refresh();}
    void columns(){HWND hdr=ListView_GetHeader(list);while(Header_GetItemCount(hdr)>0)ListView_DeleteColumn(list,0);
        const wchar_t* vol[]={L"Volume",L"Layout",L"Type",L"File System",L"Status",L"Capacity",L"Free Space",L"% Free"};int vw[]={130,60,55,75,120,85,85,55};
        const wchar_t* dsk[]={L"Disk",L"Type",L"Capacity",L"Unallocated Space",L"Status",L"Device Type",L"Partition Style"};int dw[]={80,60,85,110,80,90,90};
        bool v=top==1;int n=v?8:7;for(int i=0;i<n;++i){LVCOLUMNW c{LVCF_TEXT|LVCF_WIDTH|LVCF_FMT};c.fmt=(v&&i>=5)||(!v&&(i==2||i==3))?LVCFMT_RIGHT:LVCFMT_LEFT;c.pszText=const_cast<LPWSTR>(v?vol[i]:dsk[i]);c.cx=px(v?vw[i]:dw[i]);ListView_InsertColumn(list,i,&c);}}
    void fillList(){ListView_DeleteAllItems(list);rows.clear();columns();int row=0;
        auto put=[&](std::vector<Text> cells,int d,int r){LVITEMW it{LVIF_TEXT|LVIF_IMAGE};it.iItem=row;it.iImage=d>=0&&size_t(d)<disks.size()&&disks[size_t(d)].cdrom?1:0;it.pszText=cells[0].data();ListView_InsertItem(list,&it);for(size_t c=1;c<cells.size();++c)ListView_SetItemText(list,row,int(c),cells[c].data());rows.push_back({d,r});++row;};
        if(top==1){std::vector<std::pair<Text,Rows>> sorted;
            for(size_t d=0;d<disks.size();++d)for(size_t r=0;r<disks[d].regions.size();++r){auto& x=disks[d].regions[r];if(x.kind==0&&(x.hasVolume||partitionKind(disks[d].layout,x.part)!=Text(L"Microsoft Reserved Partition")))sorted.push_back({name(x),{int(d),int(r)}});}
            for(size_t d=0;d<disks.size();++d)if(disks[d].cdrom&&disks[d].media)sorted.push_back({L"("+disks[d].letter+L":)",{int(d),-1}});
            std::sort(sorted.begin(),sorted.end(),[](auto& a,auto& b){return _wcsicmp(a.first.c_str(),b.first.c_str())<0;});
            for(auto& [n,ix]:sorted){if(ix.region<0){put({n,L"Simple",L"Basic",L"",L"Healthy",L"",L"",L""},ix.disk,-1);continue;}auto& x=disks[size_t(ix.disk)].regions[size_t(ix.region)];
                Text pct=x.total?std::to_wstring(unsigned(x.free*100/x.total))+L" %":L"100 %";put({n,L"Simple",L"Basic",x.fs,x.status,listSize(x.length),listSize(x.total?x.free:x.length),pct},ix.disk,ix.region);}}
        else for(size_t d=0;d<disks.size();++d){auto& k=disks[d];if(k.cdrom){put({L"CD-ROM "+std::to_wstring(k.number),L"Removable",L"",L"",k.media?L"Online":L"No Media",L"DVD",L""},int(d),-1);continue;}
            ULONGLONG un=0;for(auto& x:k.regions)if(x.kind==1)un+=x.length;
            put({L"Disk "+std::to_wstring(k.number),k.initialized?L"Basic":L"Unknown",listSize(k.size),listSize(un),k.offline?L"Offline":k.initialized?L"Online":L"Not Initialized",k.removable?L"USB":L"SATA",
                !k.initialized?L"":k.layout.gpt?L"GPT":L"MBR"},int(d),-1);}}
    void refresh(){HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));disks=scan();if(selDisk>=int(disks.size()))selDisk=-1;if(selDisk>=0&&selRegion>=int(disks[size_t(selDisk)].regions.size()))selRegion=-1;
        fillList();layout();InvalidateRect(mapWnd,nullptr,TRUE);SetCursor(old);sync();
        // a disk Windows has never seen asks to be initialized, as on Windows 11
        static bool asked=false;if(!asked&&local()){asked=true;InitState s;for(auto& d:disks)if(!d.cdrom&&!d.initialized&&!d.offline)s.disks.push_back(d.number);
            if(!s.disks.empty()&&DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(70),h,initProc,LPARAM(&s))==IDOK&&s.done)refresh();}}
    void sync(){auto r=region();bool vol=r&&r->kind==0&&r->hasVolume;SendMessageW(tool,TB_ENABLEBUTTON,CmdOpen,vol&&!r->letters.empty());SendMessageW(tool,TB_ENABLEBUTTON,CmdDelete,vol&&!r->boot&&!r->system&&local());
        SendMessageW(tool,TB_ENABLEBUTTON,CmdProps,disk()!=nullptr);}
    void layout(){RECT rc{};GetClientRect(h,&rc);int y=0,bottomBar=0;ShowWindow(tool,showToolbar?SW_SHOWNA:SW_HIDE);ShowWindow(status,showStatus?SW_SHOWNA:SW_HIDE);
        if(showToolbar){SendMessageW(tool,TB_AUTOSIZE,0,0);RECT t{};GetWindowRect(tool,&t);y=t.bottom-t.top;}
        if(showStatus){SendMessageW(status,WM_SIZE,0,0);RECT s{};GetWindowRect(status,&s);bottomBar=s.bottom-s.top;int parts[]={rc.right*3/4,rc.right*7/8,-1};SendMessageW(status,SB_SETPARTS,3,LPARAM(parts));}
        int avail=std::max(1,int(rc.bottom)-y-bottomBar);if(!splitY)splitY=avail*35/100;splitY=std::clamp(splitY,px(40),std::max(px(40),avail-px(60)));
        bool both=bottom!=3,topGraph=top==2;
        if(topGraph){ShowWindow(list,bottom==3?SW_HIDE:SW_SHOWNA);MoveWindow(mapWnd,0,y,rc.right,both?splitY:avail,TRUE);if(both)MoveWindow(list,0,y+splitY+px(4),rc.right,avail-splitY-px(4),TRUE);}
        else{ShowWindow(mapWnd,both?SW_SHOWNA:SW_HIDE);MoveWindow(list,0,y,rc.right,both?splitY:avail,TRUE);if(both)MoveWindow(mapWnd,0,y+splitY+px(4),rc.right,avail-splitY-px(4),TRUE);}
        updateScroll();}
    // ---- graphical view ----
    int rowHeight(){return px(98);}
    int headerWidth(){return px(116);} // room for the icon and "Not Initialized"
    struct Box{RECT rc;int region;};
    std::vector<Box> boxes(size_t d,RECT row){std::vector<Box> out;auto& k=disks[d];if(k.cdrom){out.push_back({row,-1});return out;}
        ULONGLONG maxSize=1;for(auto& x:disks)if(!x.cdrom)maxSize=std::max(maxSize,x.size);
        double f=k.size>MiB?std::log(double(k.size)/MiB)/std::log(std::max(2.0,double(maxSize)/MiB)):0.3;f=std::clamp(f,0.3,1.0);
        int width=int((row.right-row.left)*f);std::vector<int> idx;for(size_t r=0;r<k.regions.size();++r)if(!k.regions[r].logical&&k.regions[r].kind!=2&&!(k.regions[r].kind==0&&partitionKind(k.layout,k.regions[r].part)==Text(L"Microsoft Reserved Partition")))idx.push_back(int(r));
        if(idx.empty())return out;int minW=px(92),n=int(idx.size());ULONGLONG total=0;for(int i:idx)total+=k.regions[size_t(i)].length;int rest=std::max(0,width-n*minW),x=row.left;
        for(int i:idx){int w=minW+int(rest*double(k.regions[size_t(i)].length)/double(std::max<ULONGLONG>(total,1)));RECT b{x,row.top,x+w,row.bottom};out.push_back({b,i});
            if(k.regions[size_t(i)].kind==3){ // logical drives and free space nested inside the extended partition
                std::vector<int> inner;for(size_t r=0;r<k.regions.size();++r)if(k.regions[r].logical||k.regions[r].kind==2)inner.push_back(int(r));
                int iw=std::max(0,w-px(8)),ix=x+px(4);ULONGLONG it=0;for(int j:inner)it+=k.regions[size_t(j)].length;int irest=std::max(0,iw-int(inner.size())*px(70));
                for(int j:inner){int ww=px(70)+int(irest*double(k.regions[size_t(j)].length)/double(std::max<ULONGLONG>(it,1)));out.push_back({{ix,row.top+px(6),ix+ww,row.bottom-px(4)},j});ix+=ww;}}
            x+=w;}
        return out;}
    void paintRegion(HDC dc,RECT b,const Disk& k,const Region& r,bool sel){
        int kind=r.kind==1?0:r.kind==2?3:r.kind==3?2:r.logical?4:1;HBRUSH bar=CreateSolidBrush(colors[kind]);RECT stripe{b.left+px(2),b.top+px(2),b.right-px(2),b.top+px(12)};
        if(r.kind==3){HBRUSH g=CreateSolidBrush(colors[2]);FrameRect(dc,&b,g);RECT in=b;InflateRect(&in,-1,-1);FrameRect(dc,&in,g);DeleteObject(g);DeleteObject(bar);return;}
        FillRect(dc,&stripe,bar);DeleteObject(bar);RECT body{b.left+px(2),stripe.bottom+px(2),b.right-px(2),b.bottom-px(2)};
        FillRect(dc,&body,GetSysColorBrush(COLOR_WINDOW));FrameRect(dc,&body,GetSysColorBrush(COLOR_BTNSHADOW));
        if(sel){HBRUSH hatch=CreateHatchBrush(HS_BDIAGONAL,RGB(192,192,192));SetBkMode(dc,TRANSPARENT);RECT in=body;InflateRect(&in,-2,-2);FillRect(dc,&in,hatch);DeleteObject(hatch);DrawFocusRect(dc,&in);}
        SetBkMode(dc,TRANSPARENT);SetTextColor(dc,GetSysColor(COLOR_WINDOWTEXT));RECT t{body.left+px(6),body.top+px(4),body.right-px(4),body.bottom};
        Text l1,l2,l3;if(r.kind==1||r.kind==2){l2=sizeText(r.length);l3=r.kind==1?L"Unallocated":L"Free space";}
        else{l1=r.label+(r.letters.empty()?Text{}:Text(L"  (")+r.letters[0]+L":)");l2=sizeText(r.length)+(r.fs.empty()||r.fs==L"RAW"?Text{}:L" "+r.fs);l3=r.status;if(!r.hasVolume)l1.clear();}
        (void)k;HGDIOBJ old=SelectObject(dc,bold);if(!l1.empty()){DrawTextW(dc,l1.c_str(),-1,&t,DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);}t.top+=px(16);SelectObject(dc,font);
        DrawTextW(dc,l2.c_str(),-1,&t,DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);t.top+=px(16);DrawTextW(dc,l3.c_str(),-1,&t,DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);SelectObject(dc,old);}
    void paintMap(HWND m,HDC dc){RECT rc{};GetClientRect(m,&rc);FillRect(dc,&rc,GetSysColorBrush(COLOR_BTNFACE));int legend=px(22),y=-scroll;
        for(size_t d=0;d<disks.size();++d,y+=rowHeight()){if(y+rowHeight()<0||y>rc.bottom-legend)continue;auto& k=disks[d];RECT head{px(2),y+px(2),headerWidth(),y+rowHeight()-px(2)};
            FillRect(dc,&head,GetSysColorBrush(COLOR_BTNFACE));DrawEdge(dc,&head,EDGE_RAISED,BF_RECT);if(selDisk==int(d)&&selRegion<0){RECT f=head;InflateRect(&f,-3,-3);DrawFocusRect(dc,&f);}
            SetBkMode(dc,TRANSPARENT);RECT t{head.left+px(8),head.top+px(6),head.right-px(2),head.bottom};HGDIOBJ old=SelectObject(dc,bold);
            if(HICON ic=k.cdrom?cdIcon:diskIcon){DrawIconEx(dc,t.left,t.top,ic,px(16),px(16),0,nullptr,DI_NORMAL);t.left+=px(20);}
            Text title=k.cdrom?L"CD-ROM "+std::to_wstring(k.number):L"Disk "+std::to_wstring(k.number);DrawTextW(dc,title.c_str(),-1,&t,DT_SINGLELINE);SelectObject(dc,font);
            Text info=k.cdrom?Text(L"DVD ")+(k.letter.empty()?L"":L"("+k.letter+L":)")+L"\n\n"+(k.media?L"Online":L"No Media"):
                Text(k.initialized?L"Basic":L"Unknown")+L"\n"+sizeText(k.size)+L"\n"+(k.offline?L"Offline":k.initialized?L"Online":L"Not Initialized");
            t.top+=px(16);DrawTextW(dc,info.c_str(),-1,&t,0);SelectObject(dc,old);
            RECT row{headerWidth()+px(4),y+px(2),rc.right-px(8),y+rowHeight()-px(2)};
            if(k.cdrom){RECT b{row.left,row.top,row.left+px(200),row.bottom};Region r;r.kind=1;r.length=0;HBRUSH bar=CreateSolidBrush(colors[1]);RECT s{b.left+px(2),b.top+px(2),b.right-px(2),b.top+px(12)};FillRect(dc,&s,bar);DeleteObject(bar);
                RECT body{b.left+px(2),s.bottom+px(2),b.right-px(2),b.bottom-px(2)};FillRect(dc,&body,GetSysColorBrush(COLOR_WINDOW));FrameRect(dc,&body,GetSysColorBrush(COLOR_BTNSHADOW));
                RECT tt{body.left+px(6),body.top+px(20),body.right,body.bottom};DrawTextW(dc,k.media?L"":L"No Media",-1,&tt,DT_SINGLELINE);continue;}
            for(auto& b:boxes(d,row))if(b.region>=0)paintRegion(dc,b.rc,k,k.regions[size_t(b.region)],selDisk==int(d)&&selRegion==b.region);}
        // legend: Unallocated and Primary partition always (as Windows 11), the other kinds when on screen
        RECT lg{0,rc.bottom-legend,rc.right,rc.bottom};FillRect(dc,&lg,GetSysColorBrush(COLOR_BTNFACE));DrawEdge(dc,&lg,EDGE_ETCHED,BF_TOP);bool seen[5]{true,true};
        for(auto& k:disks)for(auto& r:k.regions)seen[r.kind==1?0:r.kind==2?3:r.kind==3?2:r.logical?4:1]=true;int x=px(6);
        for(int i=0;i<5;++i)if(seen[i]){RECT sq{x,lg.top+px(6),x+px(10),lg.top+px(16)};HBRUSH b=CreateSolidBrush(colors[i]);FillRect(dc,&sq,b);DeleteObject(b);RECT tx{x+px(14),lg.top+px(3),x+px(200),lg.bottom};
            DrawTextW(dc,regionNames[i],-1,&tx,DT_SINGLELINE|DT_CALCRECT);DrawTextW(dc,regionNames[i],-1,&tx,DT_SINGLELINE);x=tx.right+px(14);}}
    void updateScroll(){RECT rc{};GetClientRect(mapWnd,&rc);SCROLLINFO si{sizeof(si),SIF_RANGE|SIF_PAGE|SIF_POS};si.nMax=int(disks.size())*rowHeight()+px(24);si.nPage=UINT(std::max(1,int(rc.bottom)));
        scroll=std::clamp(scroll,0,std::max(0,si.nMax-int(si.nPage)));si.nPos=scroll;SetScrollInfo(mapWnd,SB_VERT,&si,TRUE);}
    void hit(POINT p){selDisk=-1;selRegion=-1;RECT rc{};GetClientRect(mapWnd,&rc);int d=(p.y+scroll)/rowHeight();if(d<0||size_t(d)>=disks.size()){InvalidateRect(mapWnd,nullptr,TRUE);return;}
        selDisk=d;int y=d*rowHeight()-scroll;RECT row{headerWidth()+px(4),y+px(2),rc.right-px(8),y+rowHeight()-px(2)};
        for(auto& b:boxes(size_t(d),row))if(PtInRect(&b.rc,p))selRegion=b.region; // nested boxes come later and win
        InvalidateRect(mapWnd,nullptr,TRUE);syncList();sync();}
    void syncList(){for(size_t i=0;i<rows.size();++i)if(rows[i].disk==selDisk&&(rows[i].region==selRegion||(top!=1&&rows[i].region<0))){ListView_SetItemState(list,int(i),LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);ListView_EnsureVisible(list,int(i),FALSE);return;}
        ListView_SetItemState(list,-1,0,LVIS_SELECTED);}
    LRESULT map(HWND m,UINT msg,WPARAM w,LPARAM l){
        switch(msg){
        case WM_PAINT:{PAINTSTRUCT ps;HDC dc=BeginPaint(m,&ps);RECT rc{};GetClientRect(m,&rc);HDC mem=CreateCompatibleDC(dc);HBITMAP bmp=CreateCompatibleBitmap(dc,rc.right,rc.bottom);HGDIOBJ old=SelectObject(mem,bmp);
            paintMap(m,mem);BitBlt(dc,0,0,rc.right,rc.bottom,mem,0,0,SRCCOPY);SelectObject(mem,old);DeleteObject(bmp);DeleteDC(mem);EndPaint(m,&ps);return 0;}
        case WM_ERASEBKGND:return 1;
        case WM_LBUTTONDOWN:case WM_RBUTTONDOWN:SetFocus(m);hit({GET_X_LPARAM(l),GET_Y_LPARAM(l)});return 0;
        case WM_LBUTTONDBLCLK:hit({GET_X_LPARAM(l),GET_Y_LPARAM(l)});act(region()&&region()->kind==0?CmdProps:CmdDiskProps);return 0;
        case WM_CONTEXTMENU:{POINT p{GET_X_LPARAM(l),GET_Y_LPARAM(l)};if(p.x==-1){p={px(120),px(30)};ClientToScreen(m,&p);}HMENU menu=CreatePopupMenu();fillContext(menu);
            int cmd=GetMenuItemCount(menu)?TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,p.x,p.y,0,h,nullptr):0;DestroyMenu(menu);if(cmd)act(cmd);return 0;}
        case WM_VSCROLL:{SCROLLINFO si{sizeof(si),SIF_ALL};GetScrollInfo(m,SB_VERT,&si);int pos=si.nPos;switch(LOWORD(w)){case SB_LINEUP:pos-=px(20);break;case SB_LINEDOWN:pos+=px(20);break;
            case SB_PAGEUP:pos-=int(si.nPage);break;case SB_PAGEDOWN:pos+=int(si.nPage);break;case SB_THUMBTRACK:pos=si.nTrackPos;break;}scroll=pos;updateScroll();InvalidateRect(m,nullptr,TRUE);return 0;}
        case WM_MOUSEWHEEL:scroll-=GET_WHEEL_DELTA_WPARAM(w)/2;updateScroll();InvalidateRect(m,nullptr,TRUE);return 0;
        case WM_KEYDOWN:{if(disks.empty())return 0;if(selDisk<0)selDisk=0;auto& k=disks[size_t(selDisk)];
            if(w==VK_DOWN&&selDisk+1<int(disks.size())){++selDisk;selRegion=-1;}else if(w==VK_UP&&selDisk>0){--selDisk;selRegion=-1;}
            else if(w==VK_RIGHT&&selRegion+1<int(k.regions.size()))++selRegion;else if(w==VK_LEFT&&selRegion>=0)--selRegion;else if(w==VK_APPS){SendMessageW(m,WM_CONTEXTMENU,WPARAM(m),MAKELPARAM(-1,-1));return 0;}
            else if(w==VK_RETURN){act(region()?CmdProps:CmdDiskProps);return 0;}else if(w==VK_DELETE){act(CmdDelete);return 0;}
            InvalidateRect(m,nullptr,TRUE);syncList();sync();return 0;}
        case WM_GETDLGCODE:return DLGC_WANTARROWS;
        case WM_SETFOCUS:case WM_KILLFOCUS:InvalidateRect(m,nullptr,TRUE);return 0;}
        return DefWindowProcW(m,msg,w,l);}
    // ---- commands ----
    void act(int id){auto d=disk();auto r=region();Region cur=r?*r:Region{};
        switch(id){
        case CmdExit:DestroyWindow(h);return;
        case CmdRefresh:refresh();return;
        case CmdRescan:{HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));try{rescanDevices();}catch(const Failure&){}SetCursor(old);refresh();return;}
        case CmdCreateVhd:DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(77),h,vhdProc,0);return;
        case CmdAttachVhd:DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(78),h,vhdProc,0);return;
        case CmdHelp:MessageBoxW(h,L"Disk Management shows the disks of this computer and the volumes on them. Right-click a volume, unallocated space or a disk to create, format, resize, delete or change it.",L"Disk Management Help",MB_ICONINFORMATION);return;
        case CmdAbout:ShellAboutW(h,L"Disk Management",nullptr,LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(1)));return;
        case CmdTopDisk:case CmdTopVolume:case CmdTopGraph:top=id-CmdTopDisk;if(bottom==top)bottom=top==2?1:2;fillList();layout();return;
        case CmdBotDisk:case CmdBotVolume:case CmdBotGraph:case CmdBotHidden:bottom=id-CmdBotDisk;if(bottom==top)top=bottom==2?1:2;fillList();layout();return;
        case CmdSettings:if(DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(80),h,settingsProc,0)==IDOK)InvalidateRect(mapWnd,nullptr,TRUE);return;
        case CmdDrivePaths:DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(79),h,drivePathsProc,0);refresh();return;
        case CmdCustomize:{Parts p{showToolbar,showStatus};DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(81),h,customizeProc,LPARAM(&p));
            showToolbar=p.t;showStatus=p.s;layout();return;}}
        if(!d)return;
        auto root=[&]{return cur.letters.empty()?cur.volume:Text(1,cur.letters[0])+L":\\";};
        switch(id){
        case CmdOpen:if(d->cdrom&&!d->letter.empty())ShellExecuteW(h,L"open",(d->letter+L":\\").c_str(),nullptr,nullptr,SW_SHOWNORMAL);else if(r)ShellExecuteW(h,L"open",root().c_str(),nullptr,nullptr,SW_SHOWNORMAL);return;
        case CmdExplore:if(d->cdrom&&!d->letter.empty())ShellExecuteW(h,L"explore",(d->letter+L":\\").c_str(),nullptr,nullptr,SW_SHOWNORMAL);else if(r)ShellExecuteW(h,L"explore",root().c_str(),nullptr,nullptr,SW_SHOWNORMAL);return;
        case CmdProps:if(r&&r->hasVolume&&!r->letters.empty()){SHObjectProperties(h,SHOP_FILEPATH,root().c_str(),nullptr);return;}[[fallthrough]];
        case CmdDiskProps:if(!d->cdrom){showDiskProperties(h,d->number);}return;
        case CmdNewSimple:{if(!r)return;NewVolume s{&disks[size_t(selDisk)],cur};DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(71),h,newVolumeProc,LPARAM(&s));if(s.done)refresh();return;}
        case CmdFormat:{if(!r)return;FormatState s{cur};DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(72),h,formatProc,LPARAM(&s));if(s.done)refresh();return;}
        case CmdLetter:{if(!r)return;LetterState s{cur};DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(73),h,lettersProc,LPARAM(&s));refresh();return;}
        case CmdShrink:{if(!r)return;HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT));SizeState s{cur};try{s.max=shrinkableBytes(cur.volume);}catch(const Failure&){s.max=0;}SetCursor(old);
            DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(75),h,shrinkProc,LPARAM(&s));if(s.done)refresh();return;}
        case CmdExtend:{if(!r)return;SizeState s{cur,maxExtendSafe(cur)};DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(76),h,extendProc,LPARAM(&s));if(s.done)refresh();return;}
        case CmdActive:if(r&&MessageBoxW(h,L"The partition you selected will be marked active. If this partition does not contain a valid operating system, you might not be able to start your computer. Do you want to continue?",L"Disk Management",MB_YESNO|MB_ICONWARNING)==IDYES){markActive(cur.disk,cur.offset);refresh();}return;
        case CmdDelete:if(r){bool part=cur.kind==3;Text q=part?L"Deleting this partition will erase all data on it. Do you want to continue?":L"Deleting this volume will erase all data on it. Back up any data that you want to keep before deleting. Do you want to continue?";
                if(MessageBoxW(h,q.c_str(),part?L"Delete partition":L"Delete simple volume",MB_YESNO|MB_ICONWARNING)==IDYES){deleteVolumePartition(cur.disk,cur.offset);selRegion=-1;refresh();}}return;
        case CmdInit:{InitState s;s.disks.push_back(d->number);if(DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(70),h,initProc,LPARAM(&s))==IDOK&&s.done)refresh();return;}
        case CmdConvertGpt:case CmdConvertMbr:convertDisk(d->number,id==CmdConvertGpt);refresh();return;
        case CmdOffline:case CmdOnline:setDiskOnline(d->number,id==CmdOnline);refresh();return;}}
    LRESULT dispatch(UINT m,WPARAM w,LPARAM l){
        switch(m){
        case WM_CREATE:init();return 0;
        case WM_SIZE:layout();return 0;
        case WM_INITMENUPOPUP:{HMENU menu=HMENU(w);HMENU bar=GetMenu(h);
            if(menu==GetSubMenu(bar,1))fillAction(menu);
            CheckMenuRadioItem(menu,CmdTopDisk,CmdTopGraph,CmdTopDisk+top,MF_BYCOMMAND);CheckMenuRadioItem(menu,CmdBotDisk,CmdBotHidden,CmdBotDisk+bottom,MF_BYCOMMAND);return 0;}
        case WM_MENUSELECT:{UINT id=LOWORD(w);const wchar_t* help=id==CmdTopDisk?L"Displays a list of disks in the upper section of this window":id==CmdTopVolume?L"Displays a list of volumes in the upper section of this window":
            id==CmdTopGraph?L"Displays a graphical view in the upper section of this window":id==CmdRescan?L"Rescans all disks":id==CmdRefresh?L"Refreshes the view":L"";SendMessageW(status,SB_SETTEXTW,0,LPARAM(help));return 0;}
        case WM_COMMAND:act(LOWORD(w));return 0;
        case WM_NOTIFY:{auto n=reinterpret_cast<NMHDR*>(l);
            if(n->idFrom==ListId&&n->code==LVN_ITEMCHANGED){auto c=reinterpret_cast<NMLISTVIEW*>(l);if((c->uNewState&LVIS_SELECTED)&&size_t(c->iItem)<rows.size()){selDisk=rows[size_t(c->iItem)].disk;selRegion=rows[size_t(c->iItem)].region;InvalidateRect(mapWnd,nullptr,TRUE);sync();}return 0;}
            if(n->idFrom==ListId&&n->code==NM_DBLCLK){act(region()?CmdProps:CmdDiskProps);return 0;}
            if(n->idFrom==ListId&&n->code==NM_RCLICK){POINT p;GetCursorPos(&p);HMENU menu=CreatePopupMenu();fillContext(menu);int cmd=GetMenuItemCount(menu)?TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,p.x,p.y,0,h,nullptr):0;DestroyMenu(menu);if(cmd)act(cmd);return 0;}
            return 0;}
        case WM_LBUTTONDOWN:dragging=true;SetCapture(h);return 0;
        case WM_MOUSEMOVE:if(dragging){RECT t{};int y=0;if(showToolbar){GetWindowRect(tool,&t);y=t.bottom-t.top;}splitY=GET_Y_LPARAM(l)-y;layout();}return 0;
        case WM_LBUTTONUP:if(dragging){dragging=false;ReleaseCapture();}return 0;
        case WM_SETCURSOR:if(LOWORD(l)==HTCLIENT&&HWND(w)==h){SetCursor(LoadCursorW(nullptr,IDC_SIZENS));return TRUE;}break;
        case WM_DEVICECHANGE:SetTimer(h,1,1500,nullptr);return TRUE;
        case WM_TIMER:KillTimer(h,1);refresh();return 0;
        case WM_DESTROY:if(font)DeleteObject(font);if(bold)DeleteObject(bold);if(diskIcon)DestroyIcon(diskIcon);if(cdIcon)DestroyIcon(cdIcon);PostQuitMessage(0);return 0;}
        return DefWindowProcW(h,m,w,l);}
};
}
int showDiskManagement(Target target){
    INITCOMMONCONTROLSEX cc{sizeof(cc),ICC_LISTVIEW_CLASSES|ICC_BAR_CLASSES|ICC_UPDOWN_CLASS};InitCommonControlsEx(&cc);
    Window app(std::move(target));WNDCLASSW wc{};wc.lpfnWndProc=Window::proc;wc.hInstance=GetModuleHandleW(nullptr);wc.hIcon=LoadIconW(wc.hInstance,MAKEINTRESOURCEW(1));
    wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.hbrBackground=HBRUSH(COLOR_BTNFACE+1);wc.lpszClassName=L"Orosi.DiskManagement";wincheck(RegisterClassW(&wc)!=0,L"Register Disk Management window");
    HWND h=CreateWindowW(wc.lpszClassName,L"Disk Management",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,760,600,nullptr,nullptr,wc.hInstance,&app);
    wincheck(h!=nullptr,L"Create Disk Management window");ShowWindow(h,SW_SHOWNORMAL);
    ACCEL keys[]={{FVIRTKEY,VK_F5,CmdRefresh}};HACCEL accel=CreateAcceleratorTableW(keys,1);MSG msg{};
    while(GetMessageW(&msg,nullptr,0,0)>0){if(accel&&TranslateAcceleratorW(h,accel,&msg))continue;TranslateMessage(&msg);DispatchMessageW(&msg);}
    if(accel)DestroyAcceleratorTable(accel);return int(msg.wParam);}
}
