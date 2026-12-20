#include <windowsx.h>
#include "console.hpp"
#include "cpu_chart.hpp"
#include "disk_ops.hpp"
#include "admx.hpp"
#include "event_views.hpp"
#include "gp_dialogs.hpp"
#include "secpol.hpp"
#include "lusrmgr.hpp"
#include <commctrl.h>
#include <setupapi.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <initguid.h>
#include <oleacc.h>
#include <wrl/client.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <optional>
namespace orosi {
namespace {
enum Id {Tree=100,List,Search,Status,FilterLabel,Refresh=200,Properties,Editor,Connect,Local,Copy,Start,Stop,Open,Exit,ThemeSystem,ThemeLight,ThemeDark,MachineCerts,SaveConsole,InspectDocument,ReadPermissions,EnableTask,DisableTask,SelectChannel,LiveEvents,ImportCert,ExportCert,PauseService=240,ResumeService,RestartService,UninstallDev,HiddenDevices,ByConnection,SharePerms,StopShare,DeleteCert=254,ExportPfx,ImportPfx,CreateTaskDialog=257,ExportTaskFile,RunningTasks,CreateBasicTask=263,FilterLog=280,ClearFilter,CreateView,ImportView,ExportView,DeleteView,EditView,OpenSavedLog,SaveAllAs,ClearLog,LogProps,ServiceHelp=296};
constexpr UINT Ready=WM_APP+1;
struct Job{Module mode;Target target;unsigned serial;Text securityItem;};
struct Response{Rows rows;Text error,securityItem,descriptor;};
struct Worker{
    std::mutex lock;std::condition_variable cv;std::optional<Job> job;std::optional<Response> result;
    HWND hwnd{};bool quit=false;std::atomic<unsigned> serial{0};
    void run(){
        HRESULT init=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
        for(;;){std::unique_lock guard(lock);cv.wait(guard,[&]{return quit||job.has_value();});if(quit)break;
            auto work=std::move(*job);job.reset();guard.unlock();Response reply;
            try{checked(init,L"Initialize provider apartment");reply.securityItem=work.securityItem;if(reply.securityItem.empty())reply.rows=inspect(work.mode,work.target,[&]{return serial!=work.serial;});else reply.descriptor=permissions(work.mode,work.target,work.securityItem);}
            catch(const Failure& e){reply.error=describe(e);}catch(...){reply.error=L"Provider failed to complete.";}
            guard.lock();if(!quit&&serial==work.serial){result=std::move(reply);PostMessageW(hwnd,Ready,work.serial,0);}
        }
        if(SUCCEEDED(init))CoUninitialize();
    }
};
Text caption(HWND c){int n=GetWindowTextLengthW(c);Text s(n+1,L'\0');s.resize(GetWindowTextW(c,s.data(),n+1));return s;}
INT_PTR CALLBACK targetDialog(HWND h,UINT m,WPARAM wp,LPARAM lp){
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,lp);SetDlgItemTextW(h,50,reinterpret_cast<Text*>(lp)->c_str());SendDlgItemMessageW(h,50,EM_SETLIMITTEXT,253,0);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(wp)==IDOK){auto s=caption(GetDlgItem(h,50));if(!validMachine(s)){MessageBoxW(h,L"Enter a computer name or DNS name.",L"Computer",MB_ICONWARNING);return TRUE;}
        *reinterpret_cast<Text*>(GetWindowLongPtrW(h,DWLP_USER))=s;EndDialog(h,IDOK);return TRUE;}
    if(m==WM_COMMAND&&LOWORD(wp)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}return FALSE;
}
INT_PTR CALLBACK detailDialog(HWND h,UINT m,WPARAM w,LPARAM l){
    if(m==WM_INITDIALOG){SetDlgItemTextW(h,51,reinterpret_cast<LPCWSTR>(l));return TRUE;}
    if(m==WM_COMMAND&&(LOWORD(w)==IDOK||LOWORD(w)==IDCANCEL)){EndDialog(h,IDOK);return TRUE;}
    return FALSE;
}
class Window{
public:
    Window(const Snapin& s,Target t,WorkspaceView v):active(&s),target(std::move(t)),initial(std::move(v)){}
    HWND h{};
    static LRESULT CALLBACK proc(HWND hwnd,UINT msg,WPARAM w,LPARAM l){
        auto self=reinterpret_cast<Window*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
        if(msg==WM_NCCREATE){self=static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);self->h=hwnd;SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));}
        if(!self)return DefWindowProcW(hwnd,msg,w,l);
        try{return self->dispatch(msg,w,l);}catch(const Failure& f){MessageBoxW(hwnd,describe(f).c_str(),L"Orosi Management Console",MB_ICONERROR);}
        catch(...){MessageBoxW(hwnd,L"The operation could not complete.",L"Orosi Management Console",MB_ICONERROR);}
        return msg==WM_CREATE?-1:0;
    }
    void shortcut(int id){command(id);}
    bool users(){return active->id==Module::Users;}
    // Windows 11 Services context menu: Start, Stop, Pause, Resume, Restart, All Tasks, Refresh, Properties, Help; verbs follow the service state
    HMENU contextMenus[2]{}; // the open row menu: its items carry their own state, not the Action menu's
    void serviceMenu(HWND h,LPARAM at){auto row=selected();if(!row)return;DWORD state=0,accepted=0;
        try{auto d=serviceDetail(target,row->name);state=d.state;accepted=d.accepted;}catch(const Failure&){}
        bool stopped=state==SERVICE_STOPPED,pausable=(accepted&SERVICE_ACCEPT_PAUSE_CONTINUE)!=0,stoppable=!stopped&&(accepted&SERVICE_ACCEPT_STOP);
        auto verbs=[&](HMENU m){auto add=[&](int id,const wchar_t* text,bool on){AppendMenuW(m,MF_STRING|(on?MF_ENABLED:MF_GRAYED),UINT_PTR(id),text);};
            add(Start,L"&Start",stopped);add(Stop,L"S&top",stoppable);add(PauseService,L"Pa&use",state==SERVICE_RUNNING&&pausable);
            add(ResumeService,L"Resu&me",state==SERVICE_PAUSED&&pausable);add(RestartService,L"R&estart",stoppable);};
        HMENU menu=CreatePopupMenu(),tasks=CreatePopupMenu();verbs(menu);verbs(tasks);AppendMenuW(menu,MF_SEPARATOR,0,nullptr);
        AppendMenuW(menu,MF_POPUP,UINT_PTR(tasks),L"All Tas&ks");AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,Refresh,L"Re&fresh");
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,Properties,L"P&roperties");SetMenuDefaultItem(menu,Properties,FALSE);
        AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,ServiceHelp,L"&Help");
        POINT pt{GET_X_LPARAM(at),GET_Y_LPARAM(at)};HWND lv=GetDlgItem(h,List);
        if(at==-1){int i=ListView_GetNextItem(lv,-1,LVNI_SELECTED);RECT r{};ListView_GetItemRect(lv,i<0?0:i,&r,LVIR_LABEL);pt={r.left,r.bottom};ClientToScreen(lv,&pt);}
        contextMenus[0]=menu;contextMenus[1]=tasks;int id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);contextMenus[0]=contextMenus[1]=nullptr;
        DestroyMenu(menu);if(id)command(id);}
    bool performance()const{return active->id==Module::Performance;}
private:
    const Snapin* active;Target target;WorkspaceView initial;std::shared_ptr<Worker> worker=std::make_shared<Worker>();
    HWND tree{},list{},search{},status{},label{},chart{},preview{},tabs{},taskPreview{};bool standardView=false;PolicyFilter policyFilter;std::vector<NavNode> nav;HIMAGELIST icons{};std::vector<int> navIcon;std::vector<std::pair<Text,int>> rowIcons;std::vector<std::pair<GUID,int>> guidIcons;size_t columns=0;Text category;CpuChart cpu;HFONT font{};HBRUSH brush{};int appearance=0;bool dark=false;UINT dpi=96;
    Rows rows;std::vector<size_t> shown;Text failure;bool loading=false,live=false;
    Microsoft::WRL::ComPtr<IAccPropServices> acc;
    HWND child(int id,const wchar_t* cls,const wchar_t* title,DWORD style){
        HWND c=CreateWindowExW(0,cls,title,WS_VISIBLE|WS_CHILD|style,0,0,1,1,h,reinterpret_cast<HMENU>(INT_PTR(id)),nullptr,nullptr);
        wincheck(c!=nullptr,L"Create console control");return c;
    }
    void fonts(){
        HFONT next=CreateFontW(-MulDiv(10,dpi,72),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
        wincheck(next!=nullptr,L"Create console font");
        for(HWND c:{tree,list,search,status,label,preview,tabs})SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(next),TRUE);
        if(font)DeleteObject(font);font=next;
    }
    void theme(){
        DWORD light=1,size=4;RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",L"AppsUseLightTheme",RRF_RT_REG_DWORD,nullptr,&light,&size);
        HIGHCONTRASTW hc{sizeof(hc)};SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(hc),&hc,0);
        // Like the Windows MMC the console is a classic Win32 window: light under the System appearance
        // (its menu bar cannot turn dark), dark only when Appearance > Dark is chosen.
        (void)light;dark=!(hc.dwFlags&HCF_HIGHCONTRASTON)&&appearance==2;
        BOOL d=dark;DwmSetWindowAttribute(h,20,&d,sizeof(d));
        auto bg=dark?RGB(32,32,32):GetSysColor(COLOR_WINDOW),fg=dark?RGB(245,245,245):GetSysColor(COLOR_WINDOWTEXT);
        if(brush)DeleteObject(brush);brush=CreateSolidBrush(bg);
        ListView_SetBkColor(list,bg);ListView_SetTextBkColor(list,bg);ListView_SetTextColor(list,fg);TreeView_SetBkColor(tree,bg);TreeView_SetTextColor(tree,fg);
        for(HWND c:{tree,list,search})SetWindowTheme(c,dark?L"DarkMode_Explorer":L"Explorer",nullptr);
        CheckMenuRadioItem(GetMenu(h),ThemeSystem,ThemeDark,ThemeSystem+appearance,MF_BYCOMMAND);
        RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN);
    }
    void init(){
        dpi=GetDpiForWindow(h);
        tree=child(Tree,WC_TREEVIEWW,L"Management modules",TVS_HASLINES|TVS_LINESATROOT|TVS_HASBUTTONS|TVS_SHOWSELALWAYS|WS_TABSTOP);
        list=child(List,WC_LISTVIEWW,L"Results",LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS|LVS_OWNERDATA|WS_TABSTOP);
        search=child(Search,L"EDIT",L"",ES_AUTOHSCROLL|WS_BORDER|WS_TABSTOP);SendMessageW(search,EM_SETLIMITTEXT,256,0);
        chart=child(105,L"STATIC",L"Total processor utilization",SS_OWNERDRAW);ShowWindow(chart,SW_HIDE);
        preview=child(106,L"EDIT",L"",ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL|WS_BORDER|WS_TABSTOP);ShowWindow(preview,SW_HIDE);
        tabs=child(107,WC_TABCONTROLW,L"",WS_TABSTOP);ShowWindow(tabs,SW_HIDE);
        taskPreview=createTaskPreview(h,108);
        label=child(FilterLabel,L"STATIC",L"Filter results",SS_CENTERIMAGE);status=child(Status,L"STATIC",L"",SS_CENTERIMAGE|SS_PATHELLIPSIS);
        if(SUCCEEDED(CoCreateInstance(CLSID_AccPropServices,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&acc)))){
            for(auto [c,name]:{std::pair{tree,L"Management modules"},std::pair{list,L"Results"},std::pair{search,L"Filter results"},std::pair{status,L"Query status"}})
                acc->SetHwndPropStr(c,DWORD(OBJID_CLIENT),CHILDID_SELF,PROPID_ACC_NAME,name);
        }
        ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_LABELTIP);
        setColumns();tabsFor();
        fonts();theme();worker->hwnd=h;std::thread([w=worker]{w->run();}).detach();
        buildTree(*active);apply(initial);SetFocus(tree);
    }
    // Device Manager shows the setupapi class icons, as the Windows console does; the other modules keep the plain tree and list.
    HIMAGELIST iconList(){if(!icons){int cx=MulDiv(16,dpi,96);icons=ImageList_Create(cx,cx,ILC_COLOR32|ILC_MASK,32,8);}return icons;}
    int addClassIcon(const GUID& g){ // one image per class: the devnode tree repeats classes thousands of times
        for(auto& [known,i]:guidIcons)if(IsEqualGUID(known,g))return i;
        HICON icon=nullptr;int i=-1;if(iconList()&&SetupDiLoadClassIcon(&g,&icon,nullptr)&&icon){i=ImageList_AddIcon(icons,icon);DestroyIcon(icon);}
        guidIcons.push_back({g,i});return i;}
    int rowIcon(const Row& r){ // by class name (SPDRP_CLASS), resolved once per class
        for(auto& [name,i]:rowIcons)if(!_wcsicmp(name.c_str(),r.type.c_str()))return i;
        Text host=target.machine.empty()?Text{}:L"\\\\"+target.machine;GUID g{};DWORD n=0;int i=-1;
        if(!r.type.empty()&&SetupDiClassGuidsFromNameExW(r.type.c_str(),&g,1,&n,host.empty()?nullptr:host.c_str(),nullptr)&&n)i=addClassIcon(g);
        rowIcons.push_back({r.type,i});return i;}
    HIMAGELIST accounts=nullptr; // Local Users and Groups: the user and group icons (20, 21)
    HIMAGELIST accountIcons(){if(!accounts){int cx=MulDiv(16,dpi,96);accounts=ImageList_Create(cx,cx,ILC_COLOR32|ILC_MASK,2,0);for(int id:{20,21}){HICON i=static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(id),IMAGE_ICON,cx,cx,LR_DEFAULTCOLOR));ImageList_AddIcon(accounts,i);if(i)DestroyIcon(i);}}return accounts;}
    HIMAGELIST levelIcons{}; // Event Viewer: one icon per event level (error, warning, information)
    HIMAGELIST eventLevelIcons(){
        if(!levelIcons){int s=GetSystemMetrics(SM_CXSMICON);levelIcons=ImageList_Create(s,s,ILC_COLOR32|ILC_MASK,3,0);
            for(auto id:{IDI_ERROR,IDI_WARNING,IDI_INFORMATION}){auto i=HICON(LoadImageW(nullptr,id,IMAGE_ICON,s,s,LR_SHARED));if(i)ImageList_AddIcon(levelIcons,i);else ImageList_AddIcon(levelIcons,LoadIconW(nullptr,id));}}
        return levelIcons;}
    static int levelImage(const Row& r){if(r.cells.empty())return I_IMAGENONE;auto& l=r.cells[0];return l==L"Critical"||l==L"Error"?0:l==L"Warning"?1:2;}
    void syncListIcons(){ListView_SetImageList(list,active->id==Module::Devices?iconList():active->id==Module::Events?eventLevelIcons():active->id==Module::Users?accountIcons():nullptr,LVSIL_SMALL);}
    void loadIcons(){
        TreeView_SetImageList(tree,nullptr,TVSIL_NORMAL);ListView_SetImageList(list,nullptr,LVSIL_SMALL);if(icons){ImageList_Destroy(icons);icons=nullptr;}
        rowIcons.clear();guidIcons.clear();navIcon.assign(nav.size(),-1);static const GUID none{};
        for(size_t i=0;i<nav.size();++i)if(!IsEqualGUID(nav[i].classGuid,none)){navIcon[i]=addClassIcon(nav[i].classGuid);
            if(navIcon[i]>=0&&nav[i].parent>=0&&!nav[i].category.empty())rowIcons.push_back({nav[i].category,navIcon[i]});}
        if(icons)TreeView_SetImageList(tree,icons,TVSIL_NORMAL);syncListIcons();
    }
    // The tree of the entry point, as on Windows: one module (Event Viewer with its logs), or Computer Management.
    void buildTree(const Snapin& entry){
        TreeView_DeleteAllItems(tree);nav=navigation(entry,target);loadIcons();std::vector<HTREEITEM> items(nav.size());HTREEITEM selected=nullptr;
        for(size_t i=0;i<nav.size();++i){TVINSERTSTRUCTW node{};node.hParent=nav[i].parent<0?TVI_ROOT:items[nav[i].parent];node.hInsertAfter=TVI_LAST;
            node.item.mask=TVIF_TEXT|TVIF_PARAM;if(navIcon[i]>=0){node.item.mask|=TVIF_IMAGE|TVIF_SELECTEDIMAGE;node.item.iImage=node.item.iSelectedImage=navIcon[i];}node.item.pszText=const_cast<wchar_t*>(nav[i].title.c_str());node.item.lParam=LPARAM(i+1);items[i]=TreeView_InsertItem(tree,&node);
            if(nav[i].snapin==active&&nav[i].file==target.logFile&&(nav[i].channel.empty()||(nav[i].parent>=0&&nav[i].channel==target.channel&&nav[nav[i].parent].parent>=0)))
                if(!selected||nav[i].file)selected=items[i];}
        for(size_t i=0;i<nav.size();++i)if(nav[i].parent<0||nav[nav[i].parent].parent<0)TreeView_Expand(tree,items[i],TVE_EXPAND);
        if(!activeViewFile.empty())for(size_t i=0;i<nav.size();++i)if(nav[i].viewFile==activeViewFile)selected=items[i];
        if(!selected)for(size_t i=0;i<nav.size()&&!selected;++i)if(nav[i].snapin==active)selected=items[i];
        TreeView_SelectItem(tree,selected?selected:items.empty()?nullptr:items[0]);
    }
    HTREEITEM findItem(HTREEITEM it,size_t param){while(it){TVITEMW ti{TVIF_PARAM|TVIF_HANDLE};ti.hItem=it;TreeView_GetItem(tree,&ti);if(size_t(ti.lParam)==param)return it;if(HTREEITEM c=findItem(TreeView_GetChild(tree,it),param))return c;it=TreeView_GetNextSibling(tree,it);}return nullptr;}
    void selectCategory(const Text& cat){ // a folder row of the Group Policy Editor opens its tree node
        for(size_t i=0;i<nav.size();++i)if((!cat.empty()&&nav[i].category==cat)||(cat==L"security"&&nav[i].title==L"Security Settings")){if(HTREEITEM it=findItem(TreeView_GetRoot(tree),i+1)){TreeView_SelectItem(tree,it);TreeView_EnsureVisible(tree,it);}return;}}
    void setColumns(){
        auto names=columnsFor(active->id);while(columns)ListView_DeleteColumn(list,--columns);
        if(active->id==Module::Security&&(category==L"root"||category==L"Account Policies"||category==L"Local Policies"))names={L"Name",L"Description"}; // folder nodes, as on Windows
        if(active->id==Module::Users)names=category==L"root"?std::vector<const wchar_t*>{L"Name"}:category==L"Group"?std::vector<const wchar_t*>{L"Name",L"Description"}:names;
        for(auto n:names){LVCOLUMNW col{LVCF_WIDTH|LVCF_TEXT};col.cx=MulDiv(160,dpi,96);col.pszText=const_cast<LPWSTR>(n);ListView_InsertColumn(list,int(columns),&col);++columns;}
        if(active->id==Module::Policy){int widths[4]={300,110,80,standardView?240:0};for(int i=0;i<4;++i)ListView_SetColumnWidth(list,i,MulDiv(widths[i],dpi,96));} // Extended hides Path, as Windows does
    }
    void tabsFor(){ // one tab control, two uses: Policy Extended/Standard (bottom) and Event Viewer General/Details (above the detail pane)
        bool policy=active->id==Module::Policy;if(!tabs||(!policy&&active->id!=Module::Events))return;
        LONG_PTR st=GetWindowLongPtrW(tabs,GWL_STYLE);SetWindowLongPtrW(tabs,GWL_STYLE,policy?(st|TCS_BOTTOM):(st&~LONG_PTR(TCS_BOTTOM)));
        TabCtrl_DeleteAllItems(tabs);TCITEMW ti{TCIF_TEXT};ti.pszText=const_cast<LPWSTR>(policy?L"Extended":L"General");TabCtrl_InsertItem(tabs,0,&ti);ti.pszText=const_cast<LPWSTR>(policy?L"Standard":L"Details");TabCtrl_InsertItem(tabs,1,&ti);
        TabCtrl_SetCurSel(tabs,policy&&standardView?1:0);SetWindowPos(tabs,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_FRAMECHANGED);
    }
    void showPreview(){
        if(active->id==Module::Tasks){auto r=selected();setTaskPreview(taskPreview,target,r&&r->type==L"Scheduled task"?r->name:Text{});return;}
        if(active->id!=Module::Events&&active->id!=Module::Policy)return;Text text;
        if(auto r=selected()){try{if(active->id==Module::Events)text=TabCtrl_GetCurSel(tabs)==1?eventDetails(target,*r):eventGeneral(target,*r);else if(r->value==L"script"){Text kind=r->name;for(auto& c:kind)c=wchar_t(towlower(c));text=r->name+L"\r\n\r\nDescription:\r\nContains "+Text(r->type.rfind(L"M:",0)==0?L"computer ":L"user ")+kind+L" scripts.";}else if(r->value==L"folder"||r->identity.empty())text=r->name;else text=policyDescription(*r);}catch(const Failure& f){text=describe(f);}}
        else if(active->id==Module::Policy)text=L"Select an item to view its description.";
        SetWindowTextW(preview,text.c_str());
    }
    static Text identity(const Row& r){Text result;constexpr wchar_t hex[]=L"0123456789abcdef";for(BYTE b:r.identity){result+=hex[b>>4];result+=hex[b&15];}return result;}
    WorkspaceView currentView(){WorkspaceView v{caption(search),appearance,live};
        WINDOWPLACEMENT wp{sizeof(wp)};if(GetWindowPlacement(h,&wp)){auto r=wp.rcNormalPosition;v.width=MulDiv(r.right-r.left,96,dpi);v.height=MulDiv(r.bottom-r.top,96,dpi);v.maximized=IsZoomed(h)!=FALSE;}
        for(int i=0;i<3;++i)v.columns[i]=MulDiv(ListView_GetColumnWidth(list,i),96,dpi);
        if(auto r=selected()){v.selectedName=r->name;v.selectedType=r->type;v.selectedIdentity=identity(*r);}return v;}
    WorkspaceView pendingView;
    Text activeViewFile; // custom view of the selected tree node ("" for a log or the built-in Administrative Events)
    static Text fileDialog(HWND owner,const wchar_t* filter,const wchar_t* extension,bool save){
        wchar_t path[32768]{};OPENFILENAMEW of{sizeof(of)};of.hwndOwner=owner;of.lpstrFile=path;of.nMaxFile=32768;of.lpstrFilter=filter;of.lpstrDefExt=extension;
        of.Flags=OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|(save?OFN_OVERWRITEPROMPT:OFN_FILEMUSTEXIST);
        if(!(save?GetSaveFileNameW(&of):GetOpenFileNameW(&of)))return {};return path;}
    // Event Viewer commands: custom views, Filter Current Log, saved logs, log properties and Clear Log.
    bool overview()const{return active&&active->id==Module::Events&&target.view.empty()&&!target.logFile&&target.channel==L"@overview";} // the Overview and Summary page of the Event Viewer root
    void eventCommand(int id){
        try{
            bool view=!target.view.empty(),custom=view&&!activeViewFile.empty();
            if(overview()&&(id==FilterLog||id==SaveAllAs||id==ClearLog||id==LogProps||id==ExportView||id==ClearFilter)){MessageBoxW(h,L"Select a log or a custom view in the console tree first.",L"Event Viewer",MB_ICONINFORMATION);return;}
            if(id==FilterLog){
                if(custom){auto v=readCustomViewFile(activeViewFile);Text q=v.queryList;if(eventFilterDialog(h,target,true,q,&v)){v.queryList=q;saveCustomView(v);buildTree(*active);}return;}
                if(view)return;Text q=target.query;if(eventFilterDialog(h,target,false,q,nullptr)){target.query=q==L"*"?Text{}:q;refresh();}return;}
            if(id==ClearFilter){target.query.clear();refresh();return;}
            if(id==CreateView){CustomView v;Text q;if(!eventFilterDialog(h,target,true,q,&v))return;v.queryList=q;activeViewFile=saveCustomView(v);target.view=q;buildTree(*active);return;}
            if(id==ImportView){auto f=fileDialog(h,L"Custom view (*.xml)\0*.xml\0",L"xml",false);if(f.empty())return;
                auto v=readCustomViewFile(f);v.file.clear();v.allUsers=false;activeViewFile=saveCustomView(v);target.view=v.queryList;buildTree(*active);return;}
            if(id==ExportView&&view){auto f=fileDialog(h,L"Custom view (*.xml)\0*.xml\0",L"xml",true);if(f.empty())return;
                CustomView v=custom?readCustomViewFile(activeViewFile):CustomView{};if(!custom){v.name=L"Administrative Events";v.queryList=target.view;}exportCustomView(v,f);return;}
            if(id==DeleteView&&custom){if(MessageBoxW(h,L"Delete this custom view?",L"Event Viewer",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return;
                deleteCustomView(activeViewFile);activeViewFile.clear();target.view.clear();buildTree(*active);return;}
            if(id==EditView&&custom){eventCommand(FilterLog);return;}
            if(id==OpenSavedLog){auto f=fileDialog(h,L"Event logs (*.evtx;*.evt;*.etl)\0*.evtx;*.evt;*.etl\0",L"evtx",false);if(f.empty())return;
                target.channel=f;target.logFile=true;target.view.clear();target.query.clear();activeViewFile.clear();buildTree(*active);return;}
            if(id==SaveAllAs){auto f=fileDialog(h,L"Event log (*.evtx)\0*.evtx\0",L"evtx",true);if(f.empty())return;saveEventsAs(target,target.channel,target.view,f);return;}
            if(id==ClearLog&&!view&&!target.logFile){
                auto r=MessageBoxW(h,L"Save the events in this log before clearing it?",(L"Clear Log - "+target.channel).c_str(),MB_YESNOCANCEL|MB_ICONQUESTION);if(r==IDCANCEL)return;
                Text backup;if(r==IDYES){backup=fileDialog(h,L"Event log (*.evtx)\0*.evtx\0",L"evtx",true);if(backup.empty())return;}
                clearEventLog(target,target.channel,backup);refresh();return;}
            if(id==LogProps&&!view&&!target.logFile){if(showLogProperties(h,target,target.channel))refresh();return;}
        }catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Event Viewer",MB_ICONERROR);}}
    void apply(const WorkspaceView& view){pendingView=view;
        if(view.width&&view.height){SetWindowPos(h,nullptr,0,0,std::clamp(MulDiv(view.width,dpi,96),200,GetSystemMetrics(SM_CXVIRTUALSCREEN)),std::clamp(MulDiv(view.height,dpi,96),160,GetSystemMetrics(SM_CYVIRTUALSCREEN)),SWP_NOZORDER|SWP_NOMOVE|SWP_NOACTIVATE);
            if(IsWindowVisible(h))ShowWindow(h,view.maximized?SW_MAXIMIZE:SW_RESTORE);}
        layout();appearance=view.appearance;theme();SetWindowTextW(search,view.filter.c_str());live=view.live&&(active->id==Module::Events||active->id==Module::Performance);if(live)SetTimer(h,1,2000,nullptr);else KillTimer(h,1);}
    void layout(){
        if(!list)return;RECT r{};GetClientRect(h,&r);int w=r.right,ht=r.bottom;auto px=[&](int n){return MulDiv(n,dpi,96);};
        int margin=px(8),nav=std::min(px(235),w/3),top=px(42),bottom=px(32),body=std::max(1,ht-top-bottom);
        MoveWindow(label,margin,0,px(96),top,TRUE);MoveWindow(search,px(107),margin,std::max(1,w-px(117)),px(26),TRUE);
        MoveWindow(tree,margin,top,nav-margin,body,TRUE);int plot=active->id==Module::Performance?std::min(px(160),body/3):0;
        ShowWindow(chart,plot?SW_SHOWNA:SW_HIDE);if(plot)MoveWindow(chart,nav+margin,top,std::max(1,w-nav-2*margin),plot,TRUE);
        int tpane=active->id==Module::Tasks?std::max(px(120),(body-plot)*2/5):0; // the read-only task pages under the Task Scheduler list
        bool policy=active->id==Module::Policy;int tabH=policy?px(28):0,tab=px(26);int pane=active->id==Module::Events?std::max(px(120),(body-plot)*2/5):0;
        if(tabs){ShowWindow(tabs,policy||pane?SW_SHOWNA:SW_HIDE);if(policy)MoveWindow(tabs,nav+margin,top+body-tabH,std::max(1,w-nav-2*margin),tabH,TRUE);}
        int side=policy&&!standardView?std::min(px(200),(w-nav)/3):0; // Extended view: the description pane left of the list, as on Windows
        if(policy&&columns>=4)ListView_SetColumnWidth(list,3,standardView?px(240):0); // Path only in the Standard view (restored workspace widths do not override it)
        ShowWindow(preview,pane||side?SW_SHOWNA:SW_HIDE);
        MoveWindow(list,nav+margin+side,top+plot,std::max(1,w-nav-2*margin-side),std::max(1,body-plot-pane-tabH-tpane),TRUE);
        if(pane){MoveWindow(tabs,nav+margin,top+body-pane+px(4),std::max(1,w-nav-2*margin),tab,TRUE);MoveWindow(preview,nav+margin,top+body-pane+px(4)+tab,std::max(1,w-nav-2*margin),std::max(1,pane-px(4)-tab),TRUE);}
        else if(side)MoveWindow(preview,nav+margin,top,std::max(1,side-px(4)),std::max(1,body-tabH),TRUE);
        ShowWindow(taskPreview,tpane?SW_SHOWNA:SW_HIDE);if(tpane)MoveWindow(taskPreview,nav+margin,top+body-tpane+px(4),std::max(1,w-nav-2*margin),std::max(1,tpane-px(4)),TRUE);
        if(overview()){ShowWindow(list,SW_HIDE);ShowWindow(tabs,SW_HIDE);ShowWindow(preview,SW_SHOWNA);MoveWindow(preview,nav+margin,top,std::max(1,w-nav-2*margin),std::max(1,body),TRUE);}else if(!IsWindowVisible(list))ShowWindow(list,SW_SHOWNA);
        MoveWindow(status,margin,ht-bottom,w-2*margin,bottom,TRUE);
        if(pendingView.columns[0]>0&&columns==3){for(int i=0;i<3;++i)ListView_SetColumnWidth(list,i,px(pendingView.columns[i]));return;}
        auto width=std::max(w-nav-px(42),px(330));
        if(columns==3){ListView_SetColumnWidth(list,0,2*width/5);ListView_SetColumnWidth(list,1,width/4);ListView_SetColumnWidth(list,2,width-2*width/5-width/4);}
        else if(columns){int first=width*3/10,rest=(width-first)/int(columns-1);ListView_SetColumnWidth(list,0,first);for(size_t i=1;i<columns;++i)ListView_SetColumnWidth(list,int(i),rest);}
    }
    void refresh(bool poll=false){
        loading=true;if(!poll){failure.clear();rows.clear();filter();SetWindowTextW(preview,active->id==Module::Policy?L"Select an item to view its description.":L"");}
        SetWindowTextW(h,(Text(active->title)+L" — "+(target.machine.empty()?L"Local computer":target.machine)+L" — Orosi Management Console").c_str());
        std::lock_guard guard(worker->lock);auto serial=++worker->serial;worker->result.reset();worker->job=Job{active->id,target,serial};worker->cv.notify_one();
    }
    void filter(){
        Text q=caption(search);shown.clear();
        auto match=[&](const Text& s){return q.empty()||(!s.empty()&&FindNLSStringEx(LOCALE_NAME_USER_DEFAULT,FIND_FROMSTART|NORM_IGNORECASE,s.c_str(),int(s.size()),q.c_str(),int(q.size()),nullptr,nullptr,nullptr,0)>=0);};
        for(size_t i=0;i<rows.size();++i){auto& v=rows[i];
            // Task Scheduler folders: the tasks directly in the selected folder
            if(!category.empty()&&category.rfind(L"folder:",0)==0){if(v.type!=L"Scheduled task")continue;auto s=v.name.rfind(L'\\');
                Text f=s==Text::npos||!s?Text(L"\\"):v.name.substr(0,s);if(_wcsicmp(f.c_str(),category.c_str()+7))continue;}
            else if(!category.empty()&&_wcsicmp(v.type.c_str(),category.c_str()))continue;if(active->id==Module::Policy&&!policyFilterMatch(policyFilter,v))continue;bool hit=match(v.name)||match(v.type)||match(v.value);for(auto& c:v.cells)hit=hit||match(c);if(hit)shown.push_back(i);}
        ListView_SetItemState(list,-1,0,LVIS_SELECTED|LVIS_FOCUSED);ListView_SetItemCountEx(list,int(shown.size()),0);InvalidateRect(list,nullptr,FALSE);
        if(overview()){DWORD stops[]={80,144,236,280};SendMessageW(preview,EM_SETTABSTOPS,4,reinterpret_cast<LPARAM>(stops));SetWindowTextW(preview,shown.empty()?L"":rows[shown[0]].value.c_str());}
        Text msg=loading?L"Reading system data…":!failure.empty()?failure:std::to_wstring(shown.size())+L" of "+std::to_wstring(rows.size())+L" returned items";
        if(!loading&&failure.empty()&&active->id==Module::Events)msg=(target.view.empty()?(target.channel==L"ForwardedEvents"?Text(L"Forwarded Events"):target.channel):Text(L"Custom view"))+L"   Number of events: "+std::to_wstring(rows.size())+(shown.size()!=rows.size()?L" ("+std::to_wstring(shown.size())+L" shown)":L"")+(rows.size()>=1000?L" · latest 1000 events":L"");
        if(!loading&&failure.empty()&&active->id==Module::Policy)msg=std::to_wstring(shown.size())+L" setting(s)"+(policyFilter.on?L" · Filter On":L"");
        if(rows.size()>=4096)msg+=L" · result limit reached";
        SetWindowTextW(status,msg.c_str());NotifyWinEvent(EVENT_OBJECT_NAMECHANGE,status,OBJID_CLIENT,CHILDID_SELF);
    }
    const Row* selected(){int i=ListView_GetNextItem(list,-1,LVNI_SELECTED);return i>=0&&size_t(i)<shown.size()?&rows[shown[i]]:nullptr;}
    void command(int id){
        if(id==234){wchar_t path[32768]{};OPENFILENAMEW of{sizeof(of)};of.hwndOwner=h;of.lpstrFile=path;of.nMaxFile=32768;of.lpstrDefExt=L"msc";of.lpstrFilter=L"Console files\0*.msc\0";of.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR;
            if(GetSaveFileNameW(&of))saveWorkspace(path,*active,target,currentView());return;}
        if(id==Exit){DestroyWindow(h);return;}
        if(id==Refresh){refresh();return;}
        if(id==Connect||id==Local){Text name=id==Local?Text{}:target.machine;
            if(id==Connect&&DialogBoxParamW(nullptr,MAKEINTRESOURCEW(2),h,targetDialog,reinterpret_cast<LPARAM>(&name))!=IDOK)return;
            target.machine=name;cpu.reset();refresh();return;}
        if(id>=ThemeSystem&&id<=ThemeDark){appearance=id-ThemeSystem;theme();return;}
        if(id==MachineCerts){target.machineCertificates=!target.machineCertificates;CheckMenuItem(GetMenu(h),id,MF_BYCOMMAND|(target.machineCertificates?MF_CHECKED:MF_UNCHECKED));refresh();return;}
        if(id==HiddenDevices&&active->id==Module::Devices){target.hiddenDevices=!target.hiddenDevices;buildTree(*active);refresh();return;}
        if(id==ByConnection&&active->id==Module::Devices){target.byConnection=!target.byConnection;buildTree(*active);refresh();return;}
        if(id>=DeleteCert&&id<=ImportPfx&&active->id==Module::Certificates){auto row=selected();if(!row)return;auto copy=*row;
            try{if(certificateCommand(h,target,copy,id-DeleteCert))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Certificates",MB_ICONERROR);}return;}
        if((id==SharePerms||id==StopShare)&&active->id==Module::Shares){auto row=selected();if(!row)return;
            try{if(id==SharePerms){if(showSharePermissions(h,target,row->name))refresh();}
                else if(MessageBoxW(h,(L"Stop sharing "+row->name+L"?\r\nUsers connected to it lose their connection.").c_str(),L"Shared Folders",MB_YESNO|MB_ICONWARNING)==IDYES){stopSharing(target,row->name);refresh();}}
            catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Shared Folders",MB_ICONERROR);}return;}
        if(id>=FilterLog&&id<=LogProps&&active->id==Module::Events){eventCommand(id);return;}
        if(id==SelectChannel&&active->id==Module::Events){if(chooseChannel(h,target))refresh();return;}
        if(id==LiveEvents&&active->id==Module::Events){live=!live;if(live)SetTimer(h,1,2000,nullptr);else KillTimer(h,1);return;}
        if((id==ImportCert||id==ExportCert)&&active->id==Module::Certificates){if(auto r=selected()){auto copy=*r;certificateFile(h,target,copy,id==ImportCert);refresh();}return;}
        if(id==260&&active->id==Module::Policy){policyFilter.on=!policyFilter.on;filter();return;}
        if(id==261&&active->id==Module::Policy){if(showFilterOptions(h,policyFilter)){policyFilter.on=true;filter();}return;}
        if(id==262&&active->id==Module::Policy){filter();return;}
        if(id==231&&active->id==Module::Policy){if(auto r=selected())editRegistryPolicy(h,target,r->type==L"Computer configuration");refresh();return;}
        if((id==MountFolder||id==UnmountFolder)&&active->id==Module::Disks){manageObject(h,id,target,selected());refresh();return;}
        if(id>=DiskInitialize&&id<=DiskLetter){if(active->id==Module::Disks){manageObject(h,id,target,selected());refresh();}return;}
        if(id==ExportTaskFile&&active->id==Module::Tasks){auto row=selected();if(row&&row->type==L"Scheduled task")try{exportTask(h,target,row->name);}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Task Scheduler",MB_ICONERROR);}return;}
        if(id==RunningTasks&&active->id==Module::Tasks){showRunningTasks(h,target);refresh();return;}
        if(id==CreateBasicTask&&active->id==Module::Tasks){Text folder=category.rfind(L"folder:",0)==0?category.substr(7):Text(L"\\");
            try{if(showBasicTaskWizard(h,target,folder))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Task Scheduler",MB_ICONERROR);}return;}
        if(id==CreateTaskDialog&&active->id==Module::Tasks){auto row=selected();Text folder=L"\\";
            if(row){Text p=row->name;if(row->type==L"Scheduled task"){auto s=p.rfind(L'\\');p=s==Text::npos||!s?Text(L"\\"):p.substr(0,s);}folder=p;}
            try{if(showTaskDialog(h,target,(folder==L"\\"?folder:folder+L"\\"),true))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Task Scheduler",MB_ICONERROR);}return;}
        if(id>=NewTask&&id<=DeleteTaskFolder){if(active->id==Module::Tasks){manageObject(h,id,target,selected());refresh();}return;}
        if(active->id==Module::Users&&(id==CreateGroup||id==NewUser||id==AddToGroup||id==SetPasswordCmd||id==DeleteAccount||id==RenameAccount)){
            try{bool done=false;auto r=selected();
                if(id==NewUser)done=newUserDialog(h,target);else if(id==CreateGroup)done=newGroupDialog(h,target);
                else if(r&&id==AddToGroup&&r->type==L"Group")done=addToGroupDialog(h,target,r->name);
                else if(r&&id==SetPasswordCmd&&r->type==L"User")done=setPasswordDialog(h,target,r->name);
                else if(r&&id==DeleteAccount&&r->value!=L"folder")done=deleteAccountDialog(h,target,r->name,r->type==L"Group");
                else if(r&&id==RenameAccount&&r->value!=L"folder")done=renameAccountDialog(h,target,r->name,r->type==L"Group");
                if(done)refresh();}
            catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Local Users and Groups",MB_ICONERROR);}return;}
        if(id>=CreateGroup&&id<=EndTask){
            Module applies=id<=AddToGroup?Module::Users:id==CreateShare?Module::Shares:id<=DisableDevice?Module::Devices:Module::Tasks;
            if(active->id==applies){manageObject(h,id,target,selected());refresh();}return;}
        // Performance Monitor: Add Counters dialog, and removing the selected counter (its row identity is the counter path)
        if((id==235||id==236)&&active->id==Module::Performance&&target.machine.empty()){
            try{bool changed=false;
                if(id==235)changed=chooseCounters(h);
                else if(auto r=selected()){Text path(reinterpret_cast<const wchar_t*>(r->identity.data()),r->identity.size()/sizeof(wchar_t));auto list=perfCounters();
                    list.erase(std::remove_if(list.begin(),list.end(),[&](const PerfCounter& c){
                        return !_wcsicmp((L"\\"+c.object+(c.instance.empty()?Text():L"("+c.instance+L")")+L"\\"+c.counter).c_str(),path.c_str());}),list.end());
                    perfAssign(list);changed=true;}
                if(changed){cpu.reset();refresh();}
            }catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Performance Monitor",MB_ICONERROR);}
            return;}
        if(id==Editor){
            if(active->id==Module::Performance){live=!live;if(live)SetTimer(h,1,2000,nullptr);else KillTimer(h,1);refresh();return;}
            if(active->id==Module::Tasks){if(auto r=selected())command(r->value==L"Disabled"?EnableTask:DisableTask);return;}
            nativeAction(h,active->id,target,selected(),rows);refresh();return;}
        if(id==Open||id==InspectDocument){wchar_t path[32768]{};OPENFILENAMEW of{sizeof(of)};of.hwndOwner=h;of.lpstrFilter=L"Management consoles (*.msc)\0*.msc\0";of.lpstrFile=path;of.nMaxFile=32768;of.Flags=OFN_FILEMUSTEXIST|OFN_NOCHANGEDIR;
            if(GetOpenFileNameW(&of)){
                if(id==InspectDocument){auto data=documentInfo(path);Text report;
                    for(size_t i=0;i<std::min<size_t>(data.size(),16);++i)report+=data[i].type+L"    "+data[i].name+L"    "+data[i].value+L"\n";
                    if(data.size()>16)report+=L"Additional entries: "+std::to_wstring(data.size()-16);
                    MessageBoxW(h,report.c_str(),L"Console document",MB_OK);return;}
                bool machine=false;auto s=recoveredFile(path,machine);
                Target loaded{L"",machine};WorkspaceView view;
                if(!s&&!loadWorkspace(path,s,loaded,view))s=openDocument(h,path);
                if(s){target=std::move(loaded);active=s;setColumns();tabsFor();buildTree(*s);apply(view);}
            }return;}
        auto row=selected();if(!row)return;Text detail=row->name+L"\r\n"+row->type+L"\r\n"+row->value;
        if(id==SaveConsole&&active->id==Module::Computer&&row->type==L"Registered MMC snap-in"){
            Text registration=row->value;wchar_t path[32768]{};OPENFILENAMEW of{sizeof(of)};of.hwndOwner=h;of.lpstrFilter=L"Management consoles (*.msc)\0*.msc\0";of.lpstrDefExt=L"msc";of.lpstrFile=path;of.nMaxFile=32768;of.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR;
            if(GetSaveFileNameW(&of))saveRegisteredConsole(registration,path);return;}
        if(id==Properties&&active->id==Module::Policy){
            if(row->value==L"folder"){Text cat(reinterpret_cast<const wchar_t*>(row->identity.data()),row->identity.size()/sizeof(wchar_t));selectCategory(cat);return;}
            if(row->value==L"script"){bool machine=row->type.rfind(L"M:",0)==0;try{if(showScriptsProperties(h,target,machine,row->name))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Scripts",MB_ICONERROR);}return;}
            if(!row->identity.empty()&&row->cells.size()>=3){std::vector<Row> walk;size_t k=0;const Row* me=&*row;
                for(size_t i:shown){if(rows[i].identity.empty()||rows[i].cells.size()<3||rows[i].value==L"folder")continue;if(&rows[i]==me)k=walk.size();walk.push_back(rows[i]);}
                if(!walk.empty()){try{if(showPolicyProperties(h,target,walk,k))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Group Policy Editor",MB_ICONERROR);}}return;}
        }
        if(id==Properties&&active->id==Module::Users){
            if(row->value==L"folder"){Text cat(reinterpret_cast<const wchar_t*>(row->identity.data()),row->identity.size()/sizeof(wchar_t));selectCategory(cat==L"Users"?L"User":L"Group");return;}
            try{if(row->type==L"Group"?showGroupProperties(h,target,row->name):showUserProperties(h,target,row->name))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Local Users and Groups",MB_ICONERROR);}return;}
        if(id==Properties&&active->id==Module::Security){
            if(row->value==L"folder"){Text cat(reinterpret_cast<const wchar_t*>(row->identity.data()),row->identity.size()/sizeof(wchar_t));selectCategory(cat);return;}
            try{if(showSecurityProperties(h,target,*row))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Local Security Policy",MB_ICONERROR);}return;}
        if(id==Properties&&active->id==Module::Devices&&target.machine.empty()){if(showDeviceProperties(h,row->value))refresh();return;}
        if(id==Properties&&active->id==Module::Disks&&target.machine.empty()&&_wcsnicmp(row->name.c_str(),L"\\\\.\\PHYSICALDRIVE",17)==0){try{showDiskProperties(h,DWORD(_wtoi(row->name.c_str()+17)));}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Disk properties",MB_ICONERROR);}return;}
        if(id==Properties&&active->id==Module::Services){if(showServiceProperties(h,target,row->name))refresh();return;}
        if(id==Properties&&active->id==Module::Tasks&&row->type==L"Scheduled task"){try{if(showTaskDialog(h,target,row->name,false))refresh();}catch(const Failure& f){MessageBoxW(h,describe(f).c_str(),L"Task Scheduler",MB_ICONERROR);}return;}
        if(id==Properties){detail=itemDetails(active->id,target,*row);DialogBoxParamW(nullptr,MAKEINTRESOURCEW(3),h,detailDialog,reinterpret_cast<LPARAM>(detail.c_str()));return;}
        if(id==ReadPermissions&&hasPermissions(active->id)){
            std::lock_guard guard(worker->lock);auto n=++worker->serial;worker->result.reset();worker->job=Job{active->id,target,n,row->name};worker->cv.notify_one();SetWindowTextW(status,L"Reading permissions...");return;}
        if((id==EnableTask||id==DisableTask)&&active->id==Module::Tasks){
            Text name=row->name;Text question=(id==EnableTask?L"Enable ":L"Disable ")+name+L" on "+(target.machine.empty()?L"this computer":target.machine)+L"?";
            if(MessageBoxW(h,question.c_str(),L"Task Scheduler",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES){enableTask(target,name,id==EnableTask);refresh();}return;}
        if(id==Copy){HGLOBAL mem=GlobalAlloc(GMEM_MOVEABLE,(detail.size()+1)*sizeof(wchar_t));wincheck(mem!=nullptr,L"Allocate clipboard");
            auto data=GlobalLock(mem);if(!data){GlobalFree(mem);wincheck(false,L"Lock clipboard data");}memcpy(data,detail.c_str(),(detail.size()+1)*sizeof(wchar_t));GlobalUnlock(mem);
            if(!OpenClipboard(h)){GlobalFree(mem);wincheck(false,L"Open clipboard");}
            BOOL ok=EmptyClipboard()&&SetClipboardData(CF_UNICODETEXT,mem)!=nullptr;DWORD e=GetLastError();CloseClipboard();if(!ok){GlobalFree(mem);throw Failure{L"Copy row",e,false};}return;}
        if(id==ServiceHelp){MessageBoxW(h,L"Services lists the services on this computer. Select a service to start, stop, pause, resume or restart it, "
            L"or open its properties to change how it starts, which account it logs on with, what happens when it fails and which components it depends on.",L"Services",MB_ICONINFORMATION);return;}
        if(id>=PauseService&&id<=RestartService&&active->id==Module::Services){Text name=row->name;
            if(id==RestartService){controlService(target,name,ServiceOp::Stop);waitServiceState(target,name,SERVICE_STOPPED,30000);controlService(target,name,ServiceOp::Start);}
            else controlService(target,name,id==PauseService?ServiceOp::Pause:ServiceOp::Resume);refresh();return;}
        if(id==UninstallDev&&active->id==Module::Devices&&target.machine.empty()){
            if(MessageBoxW(h,(L"Uninstall "+row->name+L"?\r\n"+row->value).c_str(),L"Uninstall Device",MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES)return;
            if(uninstallDevice(row->value))MessageBoxW(h,L"Windows requires a restart to finish the device change.",L"Device Manager",MB_OK);refresh();return;}
        if((id==Start||id==Stop)&&active->id==Module::Services){
            Text name=row->name;Text question=(id==Start?L"Start ":L"Stop ")+name+L" on "+(target.machine.empty()?L"this computer":target.machine)+L"?";
            if(MessageBoxW(h,question.c_str(),L"Services",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES){changeService(target,name,id==Start);refresh();}
        }
    }
    LRESULT dispatch(UINT m,WPARAM w,LPARAM l){
        switch(m){
        case WM_CREATE:init();return 0;
        case WM_TIMER:if(w==1&&live&&!loading)refresh(true);return 0;
        case WM_SIZE:layout();return 0;
        case WM_SETTINGCHANGE:if(list)theme();return 0;
        case WM_DPICHANGED:{dpi=HIWORD(w);auto r=reinterpret_cast<RECT*>(l);fonts();loadIcons();SetWindowPos(h,nullptr,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOACTIVATE|SWP_NOZORDER);layout();return 0;}
        case WM_INITMENUPOPUP:{auto menu=reinterpret_cast<HMENU>(w);if(menu==contextMenus[0]||menu==contextMenus[1])return 0;const wchar_t* action=L"Edit selected setting...";
            switch(active->id){case Module::Computer:case Module::Information:action=L"Save report...";break;
            case Module::Events:action=L"Export selected event channel...";break;case Module::Devices:action=L"Scan for hardware changes";break;
            case Module::Certificates:action=L"View selected certificate...";break;case Module::Tasks:action=L"Change enabled state...";break;
            case Module::Performance:action=live?L"Stop live monitoring":L"Start live monitoring";break;default:break;}
            if(GetMenuState(menu,Editor,MF_BYCOMMAND)!=UINT(-1)){
                bool allowed=active->id==Module::Performance||active->id==Module::Devices||active->id==Module::Events||active->id==Module::Computer||active->id==Module::Information;
                if(auto r=selected())allowed|=active->id==Module::Certificates||active->id==Module::Tasks||!settingLabel(active->id,*r).empty();
                ModifyMenuW(menu,Editor,MF_BYCOMMAND|MF_STRING|(allowed&&!loading&&failure.empty()?MF_ENABLED:MF_GRAYED),Editor,action);}
            for(int id:{int(Start),int(Stop),int(PauseService),int(ResumeService),int(RestartService)})EnableMenuItem(menu,id,MF_BYCOMMAND|(active->id==Module::Services&&selected()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,HiddenDevices,MF_BYCOMMAND|(active->id==Module::Devices?MF_ENABLED:MF_GRAYED));CheckMenuItem(menu,HiddenDevices,MF_BYCOMMAND|(target.hiddenDevices?MF_CHECKED:MF_UNCHECKED));
            EnableMenuItem(menu,ByConnection,MF_BYCOMMAND|(active->id==Module::Devices&&target.machine.empty()?MF_ENABLED:MF_GRAYED));CheckMenuItem(menu,ByConnection,MF_BYCOMMAND|(target.byConnection?MF_CHECKED:MF_UNCHECKED));
            for(int c:{int(DeleteCert),int(ExportPfx),int(ImportPfx)})EnableMenuItem(menu,c,MF_BYCOMMAND|(active->id==Module::Certificates&&selected()&&target.machine.empty()?MF_ENABLED:MF_GRAYED));
            for(int c:{int(SharePerms),int(StopShare)})EnableMenuItem(menu,c,MF_BYCOMMAND|(active->id==Module::Shares&&selected()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,UninstallDev,MF_BYCOMMAND|(active->id==Module::Devices&&selected()&&target.machine.empty()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,235,MF_BYCOMMAND|(active->id==Module::Performance&&target.machine.empty()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,236,MF_BYCOMMAND|(active->id==Module::Performance&&target.machine.empty()&&selected()?MF_ENABLED:MF_GRAYED));
            for(int id:{Copy,Properties})EnableMenuItem(menu,id,MF_BYCOMMAND|(selected()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,231,MF_BYCOMMAND|(active->id==Module::Policy&&selected()?MF_ENABLED:MF_GRAYED));
            for(int id:{260,261,262})EnableMenuItem(menu,id,MF_BYCOMMAND|(active->id==Module::Policy?MF_ENABLED:MF_GRAYED));CheckMenuItem(menu,260,MF_BYCOMMAND|(policyFilter.on?MF_CHECKED:MF_UNCHECKED));
            for(int cmd:{MountFolder,UnmountFolder})EnableMenuItem(menu,cmd,MF_BYCOMMAND|(active->id==Module::Disks&&target.machine.empty()&&selected()&&selected()->type==L"Volume"?MF_ENABLED:MF_GRAYED));
            {auto r=selected();bool users=active->id==Module::Users&&r&&r->value!=L"folder";EnableMenuItem(menu,SetPasswordCmd,MF_BYCOMMAND|(users&&r->type==L"User"?MF_ENABLED:MF_GRAYED));for(int c:{int(DeleteAccount),int(RenameAccount)})EnableMenuItem(menu,c,MF_BYCOMMAND|(users?MF_ENABLED:MF_GRAYED));}
            for(int cmd=CreateGroup;cmd<=EndTask;++cmd){
                bool yes=cmd==CreateGroup||cmd==NewUser?active->id==Module::Users:cmd==AddToGroup?(active->id==Module::Users&&selected()&&selected()->type==L"Group"):
                    cmd==CreateShare?active->id==Module::Shares:cmd<=DisableDevice?(active->id==Module::Devices&&selected()&&target.machine.empty()):
                    (active->id==Module::Tasks&&selected());
                EnableMenuItem(menu,cmd,MF_BYCOMMAND|(yes?MF_ENABLED:MF_GRAYED));}
            for(int cmd:{DiskInitialize,DiskCreatePartition,DiskDeletePartition,DiskFormat,DiskLetter}){
                auto row=selected();bool disk=row&&_wcsnicmp(row->name.c_str(),L"\\\\.\\PHYSICALDRIVE",17)==0,part=row&&row->name.rfind(L"Disk #",0)==0,volume=row&&row->type==L"Volume";
                bool yes=active->id==Module::Disks&&target.machine.empty()&&((cmd==DiskInitialize||cmd==DiskCreatePartition)?disk:cmd==DiskDeletePartition?part:volume);
                if(yes&&cmd==DiskInitialize){try{{auto cur=readDisk(DWORD(_wtoi(row->name.c_str()+17)));yes=!cur.initialized||(cur.partitions.empty()&&!cur.complex);}}catch(const Failure&){yes=false;}}
                EnableMenuItem(menu,cmd,MF_BYCOMMAND|(yes?MF_ENABLED:MF_GRAYED));}
            EnableMenuItem(menu,CreateTaskDialog,MF_BYCOMMAND|(active->id==Module::Tasks?MF_ENABLED:MF_GRAYED));EnableMenuItem(menu,RunningTasks,MF_BYCOMMAND|(active->id==Module::Tasks?MF_ENABLED:MF_GRAYED));EnableMenuItem(menu,CreateBasicTask,MF_BYCOMMAND|(active->id==Module::Tasks?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,ExportTaskFile,MF_BYCOMMAND|(active->id==Module::Tasks&&selected()&&selected()->type==L"Scheduled task"?MF_ENABLED:MF_GRAYED));
            for(int cmd:{NewTask,DeleteTask,NewTaskFolder,DeleteTaskFolder}){
                bool yes=active->id==Module::Tasks&&(cmd==NewTask||cmd==NewTaskFolder||(selected()&&selected()->type==(cmd==DeleteTask?L"Scheduled task":L"Task folder")));
                EnableMenuItem(menu,cmd,MF_BYCOMMAND|(yes?MF_ENABLED:MF_GRAYED));}
            {bool ev=active->id==Module::Events,view=ev&&!target.view.empty(),custom=view&&!activeViewFile.empty(),log=ev&&!view&&!target.logFile;
                auto on=[&](int cmd,bool yes){EnableMenuItem(menu,cmd,MF_BYCOMMAND|(yes?MF_ENABLED:MF_GRAYED));};
                on(FilterLog,custom||(ev&&!view));on(ClearFilter,ev&&!view&&!target.query.empty());on(CreateView,ev);on(ImportView,ev&&target.machine.empty());on(ExportView,view);on(DeleteView,custom);on(EditView,custom);
                on(OpenSavedLog,ev&&target.machine.empty());on(SaveAllAs,ev&&target.machine.empty());on(ClearLog,log);on(LogProps,log);}
            for(int cmd:{SelectChannel,LiveEvents})EnableMenuItem(menu,cmd,MF_BYCOMMAND|(active->id==Module::Events?MF_ENABLED:MF_GRAYED));
            CheckMenuItem(menu,LiveEvents,MF_BYCOMMAND|(active->id==Module::Events&&live?MF_CHECKED:MF_UNCHECKED));
            for(int cmd:{ImportCert,ExportCert})EnableMenuItem(menu,cmd,MF_BYCOMMAND|(active->id==Module::Certificates&&selected()?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,ReadPermissions,MF_BYCOMMAND|(selected()&&hasPermissions(active->id)?MF_ENABLED:MF_GRAYED));
            for(int id:{EnableTask,DisableTask})EnableMenuItem(menu,id,MF_BYCOMMAND|(selected()&&active->id==Module::Tasks?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,SaveConsole,MF_BYCOMMAND|(active->id==Module::Computer&&selected()&&selected()->type==L"Registered MMC snap-in"?MF_ENABLED:MF_GRAYED));
            EnableMenuItem(menu,MachineCerts,MF_BYCOMMAND|(active->id==Module::Certificates?MF_ENABLED:MF_GRAYED));CheckMenuItem(menu,MachineCerts,MF_BYCOMMAND|(target.machineCertificates?MF_CHECKED:MF_UNCHECKED));return 0;}
        case WM_CONTEXTMENU:if(reinterpret_cast<HWND>(w)==GetDlgItem(h,List)&&active->id==Module::Services&&selected()){serviceMenu(h,l);return 0;}break;
        case WM_COMMAND:if(LOWORD(w)==Search&&HIWORD(w)==EN_CHANGE)filter();else command(LOWORD(w));return 0;
        case WM_NOTIFY:{auto n=reinterpret_cast<NMHDR*>(l);if(n->idFrom==Tree&&n->code==TVN_SELCHANGEDW){auto t=reinterpret_cast<NMTREEVIEWW*>(l);size_t i=size_t(t->itemNew.lParam);if(!i||i>nav.size())return 0;auto& node=nav[i-1];
                KillTimer(h,1);live=false;bool changed=active!=node.snapin;active=node.snapin;category=node.category;if(!node.channel.empty()){target.channel=node.channel;target.logFile=node.file;}
                target.view=node.view;activeViewFile=node.viewFile;target.query.clear();
                if(active->id==Module::Performance){live=true;SetTimer(h,1,2000,nullptr);}if(changed||active->id==Module::Security||active->id==Module::Users){setColumns();syncListIcons();tabsFor();}cpu.reset();layout();refresh();}
            if(n->idFrom==107&&n->code==TCN_SELCHANGE){if(active->id==Module::Policy){standardView=TabCtrl_GetCurSel(tabs)==1;setColumns();layout();showPreview();InvalidateRect(list,nullptr,FALSE);}else showPreview();}
            if(n->idFrom==List&&n->code==LVN_ITEMCHANGED){auto c=reinterpret_cast<NMLISTVIEW*>(l);if((c->uChanged&LVIF_STATE)&&(c->uNewState&LVIS_SELECTED)&&!(c->uOldState&LVIS_SELECTED))showPreview();}
            if(n->idFrom==List&&n->code==LVN_GETDISPINFOW){auto& item=reinterpret_cast<NMLVDISPINFOW*>(l)->item;
                if((item.mask&LVIF_IMAGE)&&item.iItem>=0&&size_t(item.iItem)<shown.size())item.iImage=active->id==Module::Devices?rowIcon(rows[shown[item.iItem]]):active->id==Module::Events?levelImage(rows[shown[item.iItem]]):active->id==Module::Users&&rows[shown[item.iItem]].value!=L"folder"?(rows[shown[item.iItem]].type==L"Group"?1:0):I_IMAGENONE;
                if((item.mask&LVIF_TEXT)&&item.iItem>=0&&size_t(item.iItem)<shown.size()){auto& r=rows[shown[item.iItem]];static const Text none;size_t k=size_t(item.iSubItem);
                    auto& s=!r.cells.empty()?(k<r.cells.size()?r.cells[k]:none):k==0?r.name:k==1?r.type:k==2?r.value:none;lstrcpynW(item.pszText,s.c_str(),item.cchTextMax);}}
            // owner-data list: type-ahead finds the next row whose first column starts with the typed text
            if(n->idFrom==List&&n->code==LVN_ODFINDITEMW){auto f=reinterpret_cast<NMLVFINDITEMW*>(l);if(!(f->lvfi.flags&(LVFI_STRING|LVFI_PARTIAL))||!f->lvfi.psz)return -1;
                size_t len=wcslen(f->lvfi.psz),count=shown.size();if(!len||!count)return -1;size_t start=f->iStart<0?0:size_t(f->iStart)%count;
                for(size_t k=0;k<count;++k){size_t i=(start+k)%count;auto& r=rows[shown[i]];const Text& t=r.cells.empty()?r.name:r.cells[0];
                    if(t.size()>=len&&!_wcsnicmp(t.c_str(),f->lvfi.psz,len))return LRESULT(i);}return -1;}
            if(n->idFrom==List&&(n->code==NM_DBLCLK||n->code==NM_RETURN))command(Properties);return 0;}
        case Ready:{
            Response reply;
            {std::lock_guard guard(worker->lock);if(!worker->result||w!=worker->serial)return 0;reply=std::move(*worker->result);worker->result.reset();}
            if(!reply.securityItem.empty()){
                Text detail=reply.securityItem+L"\r\n\r\n"+(reply.error.empty()?reply.descriptor:reply.error);
                filter();DialogBoxParamW(nullptr,MAKEINTRESOURCEW(3),h,detailDialog,reinterpret_cast<LPARAM>(detail.c_str()));
            }else{rows=std::move(reply.rows);failure=std::move(reply.error);loading=false;if(active->id==Module::Performance){cpu.record(rows);InvalidateRect(chart,nullptr,FALSE);}filter();if(!pendingView.selectedName.empty()){for(size_t i=0;i<shown.size();++i){const auto& r=rows[shown[i]];if(r.name==pendingView.selectedName&&r.type==pendingView.selectedType&&identity(r)==pendingView.selectedIdentity){ListView_SetItemState(list,int(i),LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);ListView_EnsureVisible(list,int(i),FALSE);break;}}pendingView.selectedName.clear();}}return 0;}
        case WM_DRAWITEM:{auto d=reinterpret_cast<DRAWITEMSTRUCT*>(l);if(chart&&d->hwndItem==chart&&brush){cpu.paint(*d,font,brush,dark,dpi);return TRUE;}break;}
        case WM_ERASEBKGND:if(brush){RECT r{};GetClientRect(h,&r);FillRect(reinterpret_cast<HDC>(w),&r,brush);return 1;}break;
        case WM_CTLCOLORSTATIC:case WM_CTLCOLOREDIT:if(brush){auto dc=reinterpret_cast<HDC>(w);SetTextColor(dc,dark?RGB(245,245,245):GetSysColor(COLOR_WINDOWTEXT));SetBkColor(dc,dark?RGB(32,32,32):GetSysColor(COLOR_WINDOW));return reinterpret_cast<LRESULT>(brush);}break;
        case WM_DESTROY:{std::lock_guard guard(worker->lock);worker->quit=true;++worker->serial;worker->cv.notify_one();PostQuitMessage(0);return 0;}
        }return DefWindowProcW(h,m,w,l);
    }
public:~Window(){if(font)DeleteObject(font);if(brush)DeleteObject(brush);if(icons)ImageList_Destroy(icons);if(levelIcons)ImageList_Destroy(levelIcons);if(accounts)ImageList_Destroy(accounts);}
};
}
int show(const Snapin& s,Target target,WorkspaceView view){
    INITCOMMONCONTROLSEX cc{sizeof(cc),ICC_TREEVIEW_CLASSES|ICC_LISTVIEW_CLASSES|ICC_TAB_CLASSES};wincheck(InitCommonControlsEx(&cc)!=0,L"Initialize common controls");
    bool maximized=view.maximized;Window app(s,std::move(target),std::move(view));WNDCLASSW wc{};wc.lpfnWndProc=Window::proc;wc.hInstance=GetModuleHandleW(nullptr);wc.hIcon=LoadIconW(wc.hInstance,MAKEINTRESOURCEW(1));wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.lpszClassName=L"Orosi.ManagementConsole";wc.lpszMenuName=MAKEINTRESOURCEW(1);
    wincheck(RegisterClassW(&wc)!=0,L"Register console window");
    auto h=CreateWindowW(wc.lpszClassName,L"Orosi Management Console",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,1000,680,nullptr,nullptr,wc.hInstance,&app);
    wincheck(h!=nullptr,L"Create console");ShowWindow(h,maximized?SW_SHOWMAXIMIZED:SW_SHOWNORMAL);
    MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){
        if(msg.message==WM_KEYDOWN){if(GetKeyState(VK_CONTROL)<0&&msg.wParam=='S'){SendMessageW(h,WM_COMMAND,234,0);continue;}if(msg.wParam==VK_F5){app.shortcut(Refresh);continue;}}
        if(msg.message==WM_SYSKEYDOWN&&msg.wParam==VK_RETURN&&GetFocus()==GetDlgItem(h,List)){app.shortcut(Properties);continue;}
        if(msg.message==WM_KEYDOWN){
            if(GetKeyState(VK_CONTROL)<0&&msg.wParam=='F'){SetFocus(GetDlgItem(h,Search));continue;}
            if(GetKeyState(VK_CONTROL)<0&&msg.wParam=='C'&&GetFocus()==GetDlgItem(h,List)){app.shortcut(Copy);continue;}if(msg.wParam==VK_RETURN&&GetFocus()==GetDlgItem(h,List)){app.shortcut(Properties);continue;}
            // Performance Monitor only: Ctrl+N adds counters, Del removes the selected one; other modules get the keys unchanged
            if(app.performance()&&GetKeyState(VK_CONTROL)<0&&msg.wParam=='N'){app.shortcut(235);continue;}
            if(app.performance()&&msg.wParam==VK_DELETE&&GetFocus()==GetDlgItem(h,List)){app.shortcut(236);continue;}
            if(app.users()&&msg.wParam==VK_DELETE&&GetFocus()==GetDlgItem(h,List)){app.shortcut(DeleteAccount);continue;} // lusrmgr: Del deletes, F2 renames
            if(app.users()&&msg.wParam==VK_F2&&GetFocus()==GetDlgItem(h,List)){app.shortcut(RenameAccount);continue;}}
        if(!IsDialogMessageW(h,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}
    }return int(msg.wParam);
}
}