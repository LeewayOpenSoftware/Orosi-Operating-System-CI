// SPDX-License-Identifier: GPL-2.0-or-later
// Interface layout adapted from mmc_new/CConsoleWnd (Mark Jansen and Eric Kohl).
#include "msc_state.hpp"
#include <mmc.h>
#include <commctrl.h>
#include <wrl/client.h>
#include <atomic>
#include <map>
#include <shlwapi.h>
namespace orosi {
using Microsoft::WRL::ComPtr;
namespace {
class SnapImages final : public IImageList {
    std::atomic<ULONG> refs{1};
    HIMAGELIST images=ImageList_Create(16,16,ILC_COLOR32|ILC_MASK,4,8);
    HRESULT reserve(long index){if(index<0||index>=4096)return E_INVALIDARG;
        if(!images)return E_OUTOFMEMORY;
        return index<ImageList_GetImageCount(images)||ImageList_SetImageCount(images,index+1)?S_OK:E_OUTOFMEMORY;}
public:
    ~SnapImages(){if(images)ImageList_Destroy(images);}
    HIMAGELIST handle() const{return images;}
    STDMETHODIMP QueryInterface(REFIID iid,void** out)override{if(!out)return E_POINTER;*out=nullptr;
        if(iid!=IID_IUnknown&&iid!=__uuidof(IImageList))return E_NOINTERFACE;
        *out=static_cast<IImageList*>(this);AddRef();return S_OK;}
    ULONG STDMETHODCALLTYPE AddRef()override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release()override{auto n=--refs;if(!n)delete this;return n;}
    STDMETHODIMP ImageListSetIcon(LONG_PTR* icon,long at)override{if(!icon)return E_INVALIDARG;
        HRESULT hr=reserve(at);if(FAILED(hr))return hr;return ImageList_ReplaceIcon(images,at,reinterpret_cast<HICON>(icon))<0?E_FAIL:S_OK;}
    STDMETHODIMP ImageListSetStrip(LONG_PTR* bitmapHandle,LONG_PTR*,long at,COLORREF mask)override{
        auto bitmap=reinterpret_cast<HBITMAP>(bitmapHandle);BITMAP b{};
        if(!GetObjectW(bitmap,sizeof(b),&b)||b.bmHeight!=16||b.bmWidth<=0||b.bmWidth%16||b.bmWidth>65536)return E_INVALIDARG;
        int count=b.bmWidth/16;if(at<0||at>4096-count)return E_INVALIDARG;
        auto hr=reserve(at+count-1);if(FAILED(hr))return hr;
        auto strip=ImageList_Create(16,16,ILC_COLOR32|ILC_MASK,count,1);if(!strip)return E_OUTOFMEMORY;
        hr=ImageList_AddMasked(strip,bitmap,mask)<0?E_FAIL:S_OK;
        for(int i=0;SUCCEEDED(hr)&&i<count;++i)if(!ImageList_Copy(images,at+i,strip,i,ILCF_MOVE))hr=E_FAIL;
        ImageList_Destroy(strip);return hr;}
};
class Host final:public IConsole2,public IConsoleNameSpace2,public IHeaderCtrl,public IResultData,public IConsoleVerb{
    ComPtr<SnapImages> scopeImages,resultImages;
    ComPtr<IHeaderCtrl> attachedHeader;
    UINT verbFlags[MMC_VERB_MAX-MMC_VERB_FIRST]{}; MMC_CONSOLE_VERB defaultVerb=MMC_VERB_NONE;
    std::atomic<ULONG> refs{1};
    ComPtr<IComponentData> data;ComPtr<IComponent> view;ComPtr<IDataObject> shown;
    ComponentState* persisted=nullptr;Text rootTitle=L"Snap-in";
    bool initialized=false,viewInitialized=false;HRESULTITEM next=1;
    std::map<HRESULTITEM,LPARAM> cookies;
    HWND dlg{},tree{},list{};HTREEITEM root{};
    int row(HRESULTITEM id){LVFINDINFOW f{};f.flags=LVFI_PARAM;f.lParam=id;return ListView_FindItem(list,-1,&f);}
    static HTREEITEM node(HSCOPEITEM id){return reinterpret_cast<HTREEITEM>(id);}
    static HSCOPEITEM id(HTREEITEM n){return reinterpret_cast<HSCOPEITEM>(n);}
    HRESULT scopeCookie(HTREEITEM item,MMC_COOKIE* c){TVITEMW v{};v.mask=TVIF_PARAM;v.hItem=item;if(!c)return E_POINTER;if(!TreeView_GetItem(tree,&v))return E_INVALIDARG;*c=v.lParam;return S_OK;}
    HRESULT neighbor(HTREEITEM item,HSCOPEITEM* out,MMC_COOKIE* c){if(!out||!c)return E_POINTER;*out=id(item);*c=0;return item?scopeCookie(item,c):S_FALSE;}
    void showNode(HTREEITEM item){
        if(!viewInitialized)return;
        if(shown){view->Notify(shown.Get(),MMCN_SHOW,FALSE,0);shown.Reset();}
        DeleteAllRsltItems();while(ListView_DeleteColumn(list,0)){}
        MMC_COOKIE cookie=0;checked(scopeCookie(item,&cookie),L"Scope cookie");
        checked(data->QueryDataObject(cookie,CCT_SCOPE,&shown),L"Query scope data");
        LPOLESTR type=nullptr;long opts=0;auto hr=view->GetResultViewType(cookie,&type,&opts);
        bool custom=type!=nullptr||(opts&MMC_VIEW_OPTIONS_OWNERDATALIST);CoTaskMemFree(type);
        if(hr!=E_NOTIMPL)checked(hr,L"Get snap-in result type");
        if(custom)throw Failure{L"Custom or owner-data result view",ERROR_NOT_SUPPORTED,false};
        checked(view->Notify(shown.Get(),MMCN_SHOW,TRUE,id(item)),L"Show snap-in results");
    }
    void restore(IUnknown* obj,const std::optional<Blob>& bytes){
        if(bytes){ComPtr<IPersistStream> p;checked(obj->QueryInterface(IID_PPV_ARGS(&p)),L"Component persistence");ComPtr<IStream> s;s.Attach(SHCreateMemStream(bytes->data(),UINT(bytes->size())));if(!s)throw Failure{L"Restore stream",ERROR_OUTOFMEMORY,false};checked(p->Load(s.Get()),L"Load component state");}
        else{ComPtr<IPersistStreamInit> p;if(SUCCEEDED(obj->QueryInterface(IID_PPV_ARGS(&p))))checked(p->InitNew(),L"Initialize new component");}
    }
    std::optional<Blob> capture(IUnknown* obj){
        ComPtr<IPersistStream> p;auto hr=obj->QueryInterface(IID_PPV_ARGS(&p));if(hr==E_NOINTERFACE)return {};checked(hr,L"Component persistence");ComPtr<IStream> s;checked(CreateStreamOnHGlobal(nullptr,TRUE,&s),L"Create component stream");checked(p->Save(s.Get(),FALSE),L"Save component");STATSTG st{};checked(s->Stat(&st,STATFLAG_NONAME),L"Component size");if(st.cbSize.QuadPart>16*1024*1024)throw Failure{L"State limit",ERROR_FILE_TOO_LARGE,false};Blob b(st.cbSize.LowPart);checked(s->Seek({},STREAM_SEEK_SET,nullptr),L"Rewind state");ULONG n{};checked(s->Read(b.data(),ULONG(b.size()),&n),L"Read state");if(n!=b.size())throw Failure{L"Incomplete state",ERROR_INVALID_DATA,false};return b;
    }
    void attach(HWND h){
        dlg=h;tree=GetDlgItem(h,80);list=GetDlgItem(h,81);if(!scopeImages||!resultImages)throw Failure{L"Image lists",ERROR_NOT_ENOUGH_MEMORY,false};TreeView_SetImageList(tree,scopeImages->handle(),TVSIL_NORMAL);SetWindowLongPtrW(list,GWL_STYLE,GetWindowLongPtrW(list,GWL_STYLE)|LVS_SHAREIMAGELISTS);ListView_SetImageList(list,resultImages->handle(),LVSIL_SMALL);ListView_SetExtendedListViewStyle(list,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);
        checked(data->Initialize(static_cast<IConsole2*>(this)),L"Initialize snap-in data");initialized=true;restore(data.Get(),persisted?persisted->data:std::nullopt);
        checked(data->CreateComponent(&view),L"Create snap-in component");checked(view->Initialize(this),L"Initialize snap-in view");viewInitialized=true;restore(view.Get(),persisted?persisted->view:std::nullopt);
        SCOPEDATAITEM info{};info.mask=SDI_STR|SDI_CHILDREN;info.lParam=0;info.displayname=rootTitle.data();info.cChildren=1;
        checked(InsertItem(&info),L"Insert root scope");root=node(info.ID);TreeView_Expand(tree,root,TVE_EXPAND);TreeView_SelectItem(tree,root);
    }
    void shutdown(){
        if(viewInitialized){viewInitialized=false;if(shown)view->Notify(shown.Get(),MMCN_SHOW,FALSE,0);view->Destroy(0);}
        shown.Reset();attachedHeader.Reset();view.Reset();if(initialized){initialized=false;data->Destroy();}data.Reset();dlg=tree=list=nullptr;
    }
    void notify(NMHDR* n){
        if(!viewInitialized)return;
        if(n->hwndFrom==tree&&n->code==TVN_SELCHANGEDW)showNode(reinterpret_cast<NMTREEVIEWW*>(n)->itemNew.hItem);
        if(n->hwndFrom==tree&&n->code==TVN_ITEMEXPANDINGW){auto v=reinterpret_cast<NMTREEVIEWW*>(n);
            ComPtr<IDataObject> object;checked(data->QueryDataObject(v->itemNew.lParam,CCT_SCOPE,&object),L"Query scope object");
            checked(data->Notify(object.Get(),MMCN_EXPAND,v->action==TVE_EXPAND,id(v->itemNew.hItem)),L"Expand scope");}
        if(n->hwndFrom==tree&&n->code==TVN_GETDISPINFOW){auto& v=reinterpret_cast<NMTVDISPINFOW*>(n)->item;SCOPEDATAITEM info{};info.lParam=v.lParam;info.mask=SDI_STR;info.ID=id(v.hItem);
            if(SUCCEEDED(data->GetDisplayInfo(&info))&&info.displayname&&info.displayname!=MMC_CALLBACK&&v.pszText)lstrcpynW(v.pszText,info.displayname,v.cchTextMax);}
        if(n->hwndFrom==list&&n->code==LVN_GETDISPINFOW){auto& v=reinterpret_cast<NMLVDISPINFOW*>(n)->item;auto it=cookies.find(v.lParam);if(it==cookies.end())return;
            RESULTDATAITEM info{};info.mask=RDI_STR;info.itemID=it->first;info.nIndex=v.iItem;info.nCol=v.iSubItem;info.lParam=it->second;
            if(SUCCEEDED(view->GetDisplayInfo(&info))&&info.str&&info.str!=MMC_CALLBACK&&v.pszText)lstrcpynW(v.pszText,info.str,v.cchTextMax);}
    }
    static INT_PTR CALLBACK proc(HWND h,UINT m,WPARAM w,LPARAM l){
        auto self=reinterpret_cast<Host*>(GetWindowLongPtrW(h,DWLP_USER));
        try{if(m==WM_INITDIALOG){self=reinterpret_cast<Host*>(l);SetWindowLongPtrW(h,DWLP_USER,l);self->attach(h);return TRUE;}
            if(!self)return FALSE;
            if(m==WM_NOTIFY){self->notify(reinterpret_cast<NMHDR*>(l));return FALSE;}
            if(m==WM_COMMAND&&(LOWORD(w)==IDOK||LOWORD(w)==IDCANCEL)){if(LOWORD(w)==IDOK&&self->persisted&&self->viewInitialized){ComponentState saved{self->capture(self->data.Get()),self->capture(self->view.Get())};*self->persisted=std::move(saved);}EndDialog(h,IDOK);return TRUE;}
            if(m==WM_DESTROY)self->shutdown();
        }catch(const Failure& f){SetDlgItemTextW(h,82,describe(f).c_str());}catch(...){SetDlgItemTextW(h,82,L"Host resource error.");}return FALSE;
    }
public:
    void run(HWND owner,IComponentData* component,ComponentState* state=nullptr,const Text& title={}){if(!title.empty())rootTitle=title;persisted=state;scopeImages.Attach(new SnapImages);resultImages.Attach(new SnapImages);data=component;auto rc=DialogBoxParamW(nullptr,MAKEINTRESOURCEW(6),owner,proc,reinterpret_cast<LPARAM>(this));if(rc==-1)wincheck(false,L"Create snap-in host");}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out)override{
        if(!out)return E_POINTER;*out=nullptr;
        if(iid==IID_IUnknown||iid==__uuidof(IConsole)||iid==__uuidof(IConsole2))*out=static_cast<IConsole2*>(this);
        else if(iid==__uuidof(IConsoleNameSpace)||iid==__uuidof(IConsoleNameSpace2))*out=static_cast<IConsoleNameSpace2*>(this);
        else if(iid==__uuidof(IImageList))return resultImages->QueryInterface(iid,out);
        else if(iid==__uuidof(IConsoleVerb))*out=static_cast<IConsoleVerb*>(this);
        else if(iid==__uuidof(IHeaderCtrl))*out=static_cast<IHeaderCtrl*>(this);
        else if(iid==__uuidof(IResultData))*out=static_cast<IResultData*>(this);
        else return E_NOINTERFACE;AddRef();return S_OK;}
    ULONG STDMETHODCALLTYPE AddRef()override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release()override{auto n=--refs;if(!n)delete this;return n;}
    STDMETHODIMP GetMainWindow(HWND* h)override{if(!h)return E_POINTER;*h=dlg;return dlg?S_OK:E_UNEXPECTED;}
    STDMETHODIMP QueryResultView(IUnknown** p)override{return QueryInterface(__uuidof(IResultData),reinterpret_cast<void**>(p));}
    STDMETHODIMP SetStatusText(LPOLESTR s)override{return SetDlgItemTextW(dlg,82,s)?S_OK:E_FAIL;}
    STDMETHODIMP MessageBox(LPCWSTR s,LPCWSTR title,UINT style,int* result)override{if(!result)return E_POINTER;*result=::MessageBoxW(dlg,s,title,style);return *result?S_OK:E_FAIL;}
    STDMETHODIMP SelectScopeItem(HSCOPEITEM item)override{return TreeView_SelectItem(tree,node(item))?S_OK:E_INVALIDARG;}
    STDMETHODIMP Expand(HSCOPEITEM item,BOOL expand)override{return TreeView_Expand(tree,node(item),expand?TVE_EXPAND:TVE_COLLAPSE)?S_OK:S_FALSE;}
    STDMETHODIMP Expand(HSCOPEITEM item)override{return Expand(item,TRUE);}
    STDMETHODIMP UpdateAllViews(IDataObject* object,LPARAM dataValue,LONG_PTR hint)override{return view?view->Notify(object,MMCN_VIEW_CHANGE,dataValue,hint):E_UNEXPECTED;}
    STDMETHODIMP IsTaskpadViewPreferred()override{return S_FALSE;}
    STDMETHODIMP InsertItem(LPSCOPEDATAITEM i)override{if(!i)return E_POINTER;if(i->mask&(SDI_PREVIOUS|SDI_NEXT))return E_NOTIMPL;
        TVINSERTSTRUCTW t{};t.hParent=i->relativeID?node(i->relativeID):(root?root:TVI_ROOT);t.hInsertAfter=i->mask&SDI_FIRST?TVI_FIRST:TVI_LAST;
        t.item.mask=TVIF_PARAM|TVIF_TEXT|TVIF_CHILDREN;t.item.lParam=i->lParam;t.item.pszText=i->mask&SDI_STR?i->displayname:LPSTR_TEXTCALLBACKW;t.item.cChildren=i->mask&SDI_CHILDREN?i->cChildren:0;
        i->ID=id(TreeView_InsertItem(tree,&t));return i->ID?S_OK:E_FAIL;}
    STDMETHODIMP DeleteItem(HSCOPEITEM item,long self)override{
        if(!item)return E_INVALIDARG;
        if(self)return TreeView_DeleteItem(tree,node(item))?S_OK:E_INVALIDARG;
        while(auto child=TreeView_GetChild(tree,node(item)))if(!TreeView_DeleteItem(tree,child))return E_FAIL;return S_OK;}
    STDMETHODIMP SetItem(LPSCOPEDATAITEM i)override{if(!i)return E_POINTER;if(i->mask&~(SDI_STR|SDI_CHILDREN|SDI_PARAM))return E_NOTIMPL;TVITEMW t{};t.hItem=node(i->ID);
        if(i->mask&SDI_STR){t.mask|=TVIF_TEXT;t.pszText=i->displayname;}if(i->mask&SDI_CHILDREN){t.mask|=TVIF_CHILDREN;t.cChildren=i->cChildren;}if(i->mask&SDI_PARAM){t.mask|=TVIF_PARAM;t.lParam=i->lParam;}return TreeView_SetItem(tree,&t)?S_OK:E_FAIL;}
    STDMETHODIMP GetItem(LPSCOPEDATAITEM i)override{if(!i)return E_POINTER;if(i->mask&~SDI_PARAM)return E_NOTIMPL;return scopeCookie(node(i->ID),&i->lParam);}
    STDMETHODIMP GetChildItem(HSCOPEITEM a,HSCOPEITEM* b,MMC_COOKIE* c)override{return neighbor(TreeView_GetChild(tree,node(a)),b,c);}
    STDMETHODIMP GetNextItem(HSCOPEITEM a,HSCOPEITEM* b,MMC_COOKIE* c)override{return neighbor(TreeView_GetNextSibling(tree,node(a)),b,c);}
    STDMETHODIMP GetParentItem(HSCOPEITEM a,HSCOPEITEM* b,MMC_COOKIE* c)override{return neighbor(TreeView_GetParent(tree,node(a)),b,c);}
    STDMETHODIMP InsertColumn(int i,LPCWSTR title,int format,int width)override{LVCOLUMNW c{};c.mask=LVCF_FMT|LVCF_WIDTH|LVCF_TEXT;c.fmt=format;c.cx=width>=0?width:MulDiv(120,GetDpiForWindow(dlg),96);c.pszText=const_cast<LPWSTR>(title);return ListView_InsertColumn(list,i,&c)>=0?S_OK:E_FAIL;}
    STDMETHODIMP DeleteColumn(int i)override{return ListView_DeleteColumn(list,i)?S_OK:E_FAIL;}
    STDMETHODIMP SetColumnText(int i,LPCWSTR text)override{LVCOLUMNW c{};c.mask=LVCF_TEXT;c.pszText=const_cast<LPWSTR>(text);return ListView_SetColumn(list,i,&c)?S_OK:E_FAIL;}
    STDMETHODIMP GetColumnWidth(int i,int* w)override{if(!w)return E_POINTER;*w=ListView_GetColumnWidth(list,i);return S_OK;}
    STDMETHODIMP SetColumnWidth(int i,int w)override{return SendMessageW(list,LVM_SETCOLUMNWIDTH,i,w)?S_OK:E_FAIL;}
    STDMETHODIMP InsertItem(LPRESULTDATAITEM i)override{if(!i)return E_POINTER;if(cookies.size()>=16384)return HRESULT_FROM_WIN32(ERROR_MORE_DATA);
        if(i->nCol)return E_INVALIDARG;LVITEMW v{};v.mask=LVIF_TEXT|LVIF_PARAM;v.iItem=i->mask&RDI_INDEX?i->nIndex:ListView_GetItemCount(list);
        v.pszText=i->mask&RDI_STR?i->str:LPSTR_TEXTCALLBACKW;v.lParam=next++;if(i->mask&RDI_IMAGE){v.mask|=LVIF_IMAGE;v.iImage=i->nImage;}
        try{cookies.emplace(v.lParam,i->lParam);}catch(...){return E_OUTOFMEMORY;}
        i->itemID=v.lParam;i->nIndex=ListView_InsertItem(list,&v);if(i->nIndex<0){cookies.erase(v.lParam);return E_FAIL;}
        for(int c=1;c<Header_GetItemCount(ListView_GetHeader(list));++c)ListView_SetItemText(list,i->nIndex,c,LPSTR_TEXTCALLBACKW);return S_OK;}
    STDMETHODIMP DeleteItem(HRESULTITEM item,int col)override{if(col)return E_NOTIMPL;int i=row(item);if(i<0)return E_INVALIDARG;if(!ListView_DeleteItem(list,i))return E_FAIL;cookies.erase(item);return S_OK;}
    STDMETHODIMP DeleteAllRsltItems()override{if(!ListView_DeleteAllItems(list))return E_FAIL;cookies.clear();return S_OK;}
    STDMETHODIMP FindItemByLParam(LPARAM p,HRESULTITEM* out)override{if(!out)return E_POINTER;for(auto& [k,v]:cookies)if(v==p){*out=k;return S_OK;}*out=0;return S_FALSE;}
    STDMETHODIMP SetItem(LPRESULTDATAITEM i)override{if(!i)return E_POINTER;if(i->mask&~(RDI_PARAM|RDI_STR))return E_NOTIMPL;int idx=row(i->itemID);if(idx<0)return E_INVALIDARG;
        if(i->mask&RDI_PARAM)cookies.at(i->itemID)=i->lParam;if(i->mask&RDI_STR){LVITEMW v{};v.iSubItem=i->nCol;v.pszText=i->str;if(!SendMessageW(list,LVM_SETITEMTEXTW,idx,reinterpret_cast<LPARAM>(&v)))return E_FAIL;}return S_OK;}
    STDMETHODIMP GetItem(LPRESULTDATAITEM i)override{if(!i)return E_POINTER;auto it=cookies.find(i->itemID);if(it==cookies.end())return E_INVALIDARG;
        if(i->mask&~(RDI_INDEX|RDI_PARAM))return E_NOTIMPL;i->nIndex=row(i->itemID);i->lParam=it->second;return S_OK;}
    STDMETHODIMP UpdateItem(HRESULTITEM id)override{int i=row(id);return i>=0&&ListView_RedrawItems(list,i,i)?S_OK:E_INVALIDARG;}
    STDMETHODIMP ModifyItemState(int index,HRESULTITEM item,UINT add,UINT remove)override{int i=item?row(item):index;if(i<0)return E_INVALIDARG;ListView_SetItemState(list,i,add,add|remove);return S_OK;}
    STDMETHODIMP SetDescBarText(LPOLESTR s)override{return SetStatusText(s);}
    STDMETHODIMP SetViewMode(long mode)override{return mode==MMCLV_VIEWSTYLE_REPORT?S_OK:E_NOTIMPL;}
    STDMETHODIMP GetViewMode(long* mode)override{if(!mode)return E_POINTER;*mode=MMCLV_VIEWSTYLE_REPORT;return S_OK;}
    STDMETHODIMP SetHeader(LPHEADERCTRL header)override{attachedHeader=header;return S_OK;}
    STDMETHODIMP SetToolbar(LPTOOLBAR)override{return E_NOTIMPL;}
    STDMETHODIMP QueryScopeImageList(LPIMAGELIST* p)override{return scopeImages->QueryInterface(__uuidof(IImageList),reinterpret_cast<void**>(p));}
    STDMETHODIMP QueryResultImageList(LPIMAGELIST* p)override{return resultImages->QueryInterface(__uuidof(IImageList),reinterpret_cast<void**>(p));}
    STDMETHODIMP QueryConsoleVerb(LPCONSOLEVERB* p)override{return QueryInterface(__uuidof(IConsoleVerb),reinterpret_cast<void**>(p));}
    STDMETHODIMP GetVerbState(MMC_CONSOLE_VERB v,MMC_BUTTON_STATE flag,BOOL* out)override{if(!out)return E_POINTER;if(v<MMC_VERB_FIRST||v>=MMC_VERB_MAX)return E_INVALIDARG;*out=(verbFlags[v-MMC_VERB_FIRST]&flag)!=0;return S_OK;}
    STDMETHODIMP SetVerbState(MMC_CONSOLE_VERB v,MMC_BUTTON_STATE flag,BOOL on)override{if(v<MMC_VERB_FIRST||v>=MMC_VERB_MAX)return E_INVALIDARG;auto& bits=verbFlags[v-MMC_VERB_FIRST];if(on)bits|=flag;else bits&=~UINT(flag);return S_OK;}
    STDMETHODIMP SetDefaultVerb(MMC_CONSOLE_VERB v)override{if(v!=MMC_VERB_NONE&&(v<MMC_VERB_FIRST||v>=MMC_VERB_MAX))return E_INVALIDARG;defaultVerb=v;return S_OK;}
    STDMETHODIMP GetDefaultVerb(MMC_CONSOLE_VERB* out)override{if(!out)return E_POINTER;*out=defaultVerb;return S_OK;}
    STDMETHODIMP NewWindow(HSCOPEITEM,ULONG)override{return E_NOTIMPL;}
    STDMETHODIMP AddExtension(HSCOPEITEM,LPCLSID)override{return E_NOTIMPL;}
    STDMETHODIMP GetColumnText(int,LPOLESTR*)override{return E_NOTIMPL;}
    STDMETHODIMP GetNextItem(LPRESULTDATAITEM)override{return E_NOTIMPL;}
    STDMETHODIMP ModifyViewStyle(MMC_RESULT_VIEW_STYLE,MMC_RESULT_VIEW_STYLE)override{return E_NOTIMPL;}
    STDMETHODIMP Sort(int column,DWORD flags,LPARAM user)override{
        auto header=ListView_GetHeader(list);int columns=Header_GetItemCount(header);
        if(column<0||column>=columns||flags&~(RSI_DESCENDING|RSI_NOSORTICON))return E_INVALIDARG;
        struct Entry{MMC_COOKIE cookie;Text text;};
        struct Order{std::map<LPARAM,Entry> entries;ComPtr<IResultDataCompare> compare;LPARAM user;int direction,column;HRESULT hr=S_OK;};
        Order order{};order.user=user;order.column=column;order.direction=flags&RSI_DESCENDING?-1:1;
        view.As(&order.compare);
        try{for(int index=0;index<ListView_GetItemCount(list);++index){LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=index;if(!ListView_GetItem(list,&item))return E_FAIL;
            auto cookie=cookies.find(item.lParam);if(cookie==cookies.end())return E_UNEXPECTED;
            wchar_t text[4096]{};if(!order.compare)ListView_GetItemText(list,index,column,text,4096);
            order.entries.emplace(item.lParam,Entry{cookie->second,text});}}
        catch(...){return E_OUTOFMEMORY;}
        auto cmp=[](LPARAM a,LPARAM b,LPARAM arg)->int{
            auto& o=*reinterpret_cast<Order*>(arg);if(FAILED(o.hr))return 0;
            const auto& left=o.entries.find(a)->second;const auto& right=o.entries.find(b)->second;int result=o.column;
            if(o.compare)o.hr=o.compare->Compare(o.user,left.cookie,right.cookie,&result);
            else result=CompareStringOrdinal(left.text.c_str(),-1,right.text.c_str(),-1,TRUE)-CSTR_EQUAL;
            return ((result>0)-(result<0))*o.direction;};
        if(!ListView_SortItems(list,+cmp,reinterpret_cast<LPARAM>(&order)))return E_FAIL;if(FAILED(order.hr))return order.hr;
        for(int i=0;i<columns;++i){HDITEMW item{};item.mask=HDI_FORMAT;if(!Header_GetItem(header,i,&item))return E_FAIL;
            item.fmt&=~(HDF_SORTUP|HDF_SORTDOWN);if(i==column&&!(flags&RSI_NOSORTICON))item.fmt|=flags&RSI_DESCENDING?HDF_SORTDOWN:HDF_SORTUP;
            if(!Header_SetItem(header,i,&item))return E_FAIL;}return S_OK;}
    STDMETHODIMP SetItemCount(int,DWORD)override{return E_NOTIMPL;}
};
}
void runComponent(HWND owner,IComponentData* component){ComPtr<Host> host;host.Attach(new Host);host->run(owner,component);}
class LegacyContext {
    HMODULE library{};void* app{};using Finish=void(WINAPI*)(void*);Finish finish{};
public:
    void start(){
        auto path=modulePath();path.resize(path.find_last_of(L"\\/")+1);path+=L"OrosiMfc42.dll";
        library=LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
        wincheck(library!=nullptr,L"Load Services MFC 4.2 adapter");
        using Start=HRESULT(WINAPI*)(void**);auto begin=reinterpret_cast<Start>(GetProcAddress(library,"StartMfcContext"));finish=reinterpret_cast<Finish>(GetProcAddress(library,"EndMfcContext"));
        if(!begin||!finish)throw Failure{L"MFC adapter exports",ERROR_PROC_NOT_FOUND,false};checked(begin(&app),L"Initialize Services application context");}
    ~LegacyContext(){if(finish&&app)finish(app);if(library)FreeLibrary(library);}
};
void activate(HWND owner,const Text& guid,ComponentState* state,const Text& title={}){
    INITCOMMONCONTROLSEX controls{sizeof(controls),ICC_TREEVIEW_CLASSES|ICC_LISTVIEW_CLASSES};wincheck(InitCommonControlsEx(&controls)!=FALSE,L"Initialize host controls");
    if(guid.starts_with(L"FX:"))throw Failure{L"Managed snap-ins require an FX host",ERROR_NOT_SUPPORTED,false};
    CLSID cls{};checked(CLSIDFromString(guid.c_str(),&cls),L"Snap-in CLSID");
    Text path=L"SOFTWARE\\Microsoft\\MMC\\SnapIns\\"+guid;HKEY key{};
    auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,path.c_str(),0,KEY_READ,&key);if(rc)throw Failure{L"Native MMC registration",DWORD(rc),false};RegCloseKey(key);
    LegacyContext legacy;if(!_wcsicmp(guid.c_str(),L"{58221C66-EA27-11CF-ADCF-00AA00A80033}"))legacy.start();
    ComPtr<IComponentData> component;checked(CoCreateInstance(cls,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&component)),L"Activate registered native snap-in");
    ComPtr<Host> host;host.Attach(new Host);host->run(owner,component.Get(),state,title.empty()?guid:title);
}
void hostSnapin(HWND h,const Text& guid){activate(h,guid,nullptr);}
void hostDocumentNode(HWND h,const DocumentNode& node,ComponentState& state){activate(h,node.clsid,&state,node.title);}
}