#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wrl/client.h>

#include <atomic>
#include <cwctype>
#include <iterator>
#include <memory>
#include <new>
#include <string>

#include "resource.h"

using Microsoft::WRL::ComPtr;

namespace {
HMODULE module = nullptr;
std::atomic<long> objects{0};
constexpr WCHAR mount_prefix[] = L"Local\\PanshFS_Mount_";
constexpr UINT status_timer = 1;

enum class Status : BYTE { unavailable, plaintext, locked, unlocked };

struct Verb {
    GUID id;
    PCWSTR title;
    PCWSTR argument;
    bool file_only = false;
};

constexpr Verb root_verb{
    {0xe99d8637, 0xc74e, 0x4f8f, {0x9a, 0xf7, 0xea, 0xe4, 0xb3, 0x0f, 0xb5, 0xae}}, L"PanshFS", nullptr};

constexpr Verb verbs[] = {
    {{0xdb00d7d7, 0x6c64, 0x422c, {0x94, 0xb2, 0xd2, 0x28, 0x38, 0xd1, 0x4b, 0x24}},
     L"文件加解密...", L"--file-crypto", true},
    {{0x04c78a3a, 0x26ce, 0x463c, {0xbc, 0x3d, 0xcd, 0x38, 0x7b, 0x1e, 0x15, 0x7f}},
     L"分享…", L"--share"},
};

constexpr GUID status_page{0x4dcfde99, 0x445b, 0x41fb, {0xbd, 0xf8, 0x4f, 0x72, 0x0b, 0x25, 0xdc, 0xda}};
constexpr GUID unlocked_overlay{0xf5098638, 0xf77c, 0x46e1, {0x86, 0xc0, 0xa4, 0x55, 0x5a, 0x17, 0x69, 0x9d}};

bool on_panshfs(PCWSTR path) {
    if (path == nullptr || !((path[0] >= L'A' && path[0] <= L'Z') ||
                             (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\') {
        return false;
    }
    WCHAR event_name[std::size(mount_prefix) + 1]{};
    wcscpy_s(event_name, mount_prefix);
    event_name[std::size(mount_prefix) - 1] = static_cast<WCHAR>(std::towupper(path[0]));
    const HANDLE handle = OpenMutexW(SYNCHRONIZE, FALSE, event_name);
    if (!handle) {
        return false;
    }
    CloseHandle(handle);
    return true;
}

std::wstring selected_path(IShellItemArray* items, SIGDN format) {
    DWORD count = 0;
    if (!items || FAILED(items->GetCount(&count)) || count != 1) {
        return {};
    }
    ComPtr<IShellItem> item;
    PWSTR path = nullptr;
    if (FAILED(items->GetItemAt(0, &item)) || FAILED(item->GetDisplayName(format, &path))) {
        return {};
    }
    std::unique_ptr<WCHAR, decltype(&CoTaskMemFree)> holder(path, CoTaskMemFree);
    return on_panshfs(path) ? std::wstring(path) : std::wstring{};
}

bool selection_is_folder(IShellItemArray* items) {
    ComPtr<IShellItem> item;
    ComPtr<IParentAndItem> location;
    if (FAILED(items->GetItemAt(0, &item)) || FAILED(item.As(&location))) return false;
    ComPtr<IShellFolder> parent;
    PITEMID_CHILD child = nullptr;
    if (FAILED(location->GetParentAndItem(nullptr, &parent, &child))) return false;
    WIN32_FIND_DATAW entry{};
    const bool folder = parent && child && SUCCEEDED(SHGetDataFromIDListW(parent.Get(), child, SHGDFIL_FINDDATA, &entry, sizeof(entry)))
        && (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    CoTaskMemFree(const_cast<ITEMID_CHILD*>(child));
    return folder;
}

std::wstring app_executable() {
    // A test installer uses a fixed per-user install directory.
    PWSTR local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &local))) return {};
    std::unique_ptr<WCHAR, decltype(&CoTaskMemFree)> holder(local, CoTaskMemFree);
    std::wstring executable(local);
    executable.append(L"\\Programs\\PanshFS Test\\PanshFS.exe");
    return executable;
}

HRESULT menu_icon(PWSTR* icon) {
    WCHAR filename[MAX_PATH]{};
    const DWORD length = GetModuleFileNameW(module, filename, ARRAYSIZE(filename));
    if (length == 0 || length >= ARRAYSIZE(filename)) return E_FAIL;
    return SHStrDupW((std::wstring(filename, length) + L",-101").c_str(), icon);
}

std::wstring quote(const std::wstring& value) {
    // Filesystem paths cannot contain a quote. Escape trailing backslashes.
    const auto last = value.find_last_not_of(L'\\');
    const size_t trailing = last == std::wstring::npos ? value.size() : value.size() - last - 1;
    return L"\"" + value + std::wstring(trailing, L'\\') + L"\"";
}

class Lifetime {
public:
    Lifetime() { ++objects; }
    ~Lifetime() { --objects; }
    ULONG add_ref() { return ++refs_; }

    template <typename T>
    ULONG release(T* owner) {
        const auto value = --refs_;
        if (!value) {
            delete owner;
        }
        return value;
    }

private:
    std::atomic<ULONG> refs_{1};
};

class CommandList;

class Command final : public IExplorerCommand {
public:
    explicit Command(const Verb& verb) : verb_(verb) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (iid != IID_IUnknown && iid != __uuidof(IExplorerCommand)) return E_NOINTERFACE;
        *result = static_cast<IExplorerCommand*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return lifetime_.add_ref(); }
    ULONG STDMETHODCALLTYPE Release() override { return lifetime_.release(this); }
    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray*, LPWSTR* title) override {
        return SHStrDupW(verb_.title, title);
    }
    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*, LPWSTR* icon) override try {
        *icon = nullptr;
        return verb_.argument ? E_NOTIMPL : menu_icon(icon);
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*, LPWSTR* tip) override {
        *tip = nullptr;
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* name) override {
        *name = verb_.id;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items, BOOL, EXPCMDSTATE* state) override try {
        if (verb_.argument) {
            *state = ECS_ENABLED;  // The parent already checked this selection.
            return S_OK;
        }
        const auto path = selected_path(items, SIGDN_DESKTOPABSOLUTEPARSING);
        *state = path.empty() ? ECS_HIDDEN : ECS_ENABLED;
        folder_ = !path.empty() && (path.size() == 3 || selection_is_folder(items));
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items, IBindCtx*) override try {
        if (!verb_.argument) return E_NOTIMPL;
        const auto path = selected_path(items, SIGDN_FILESYSPATH);
        if (path.empty()) return E_INVALIDARG;
        const auto executable = app_executable();
        if (executable.empty()) return E_FAIL;
        std::wstring command = quote(executable) + L" " + verb_.argument;
        command += L" " + quote(path);
        command += L" --mount " + path.substr(0, 2);
        const auto folder = executable.substr(0, executable.find_last_of(L'\\'));
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                            folder.c_str(), &startup, &process)) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* flags) override {
        *flags = verb_.argument ? ECF_DEFAULT : ECF_HASSUBCOMMANDS;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** commands) override;

private:
    Lifetime lifetime_;
    const Verb& verb_;
    bool folder_ = false;
};

class CommandList final : public IEnumExplorerCommand {
public:
    explicit CommandList(bool folder, size_t position = 0) : folder_(folder), position_(position) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (iid != IID_IUnknown && iid != __uuidof(IEnumExplorerCommand)) return E_NOINTERFACE;
        *result = static_cast<IEnumExplorerCommand*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return lifetime_.add_ref(); }
    ULONG STDMETHODCALLTYPE Release() override { return lifetime_.release(this); }
    HRESULT STDMETHODCALLTYPE Next(ULONG count, IExplorerCommand** commands, ULONG* fetched) override {
        if ((!commands && count) || (!fetched && count != 1)) return E_POINTER;
        ULONG created = 0;
        if (fetched) *fetched = 0;
        const auto original = position_;
        while (created < count && position_ < std::size(verbs)) {
            const auto& verb = verbs[position_++];
            if (folder_ && verb.file_only) continue;
            auto* command = new (std::nothrow) Command(verb);
            if (!command) {
                for (ULONG i = 0; i < created; ++i) {
                    commands[i]->Release();
                    commands[i] = nullptr;
                }
                position_ = original;
                return E_OUTOFMEMORY;
            }
            commands[created++] = command;
        }
        if (fetched) *fetched = created;
        return created == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Skip(ULONG count) override {
        while (count && position_ < std::size(verbs)) {
            if (!folder_ || !verbs[position_].file_only) --count;
            ++position_;
        }
        return count ? S_FALSE : S_OK;
    }
    HRESULT STDMETHODCALLTYPE Reset() override {
        position_ = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IEnumExplorerCommand** commands) override {
        if (!commands) return E_POINTER;
        *commands = new (std::nothrow) CommandList(folder_, position_);
        return *commands ? S_OK : E_OUTOFMEMORY;
    }

private:
    Lifetime lifetime_;
    bool folder_;
    size_t position_;
};

HRESULT Command::EnumSubCommands(IEnumExplorerCommand** commands) {
    if (!commands) return E_POINTER;
    *commands = nullptr;
    if (verb_.argument) return E_NOTIMPL;
    *commands = new (std::nothrow) CommandList(folder_);
    return *commands ? S_OK : E_OUTOFMEMORY;
}

Status query_status(PCWSTR path) {
    if (!on_panshfs(path)) return Status::unavailable;
    // The filesystem reports these flags from the current key match.
    const DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_DIRECTORY) {
        return Status::unavailable;
    }
    if (!(attributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)) {
        return attributes & FILE_ATTRIBUTE_OFFLINE ? Status::unavailable : Status::plaintext;
    }
    return attributes & FILE_ATTRIBUTE_OFFLINE ? Status::locked : Status::unlocked;
}

struct StatusRequest {
    explicit StatusRequest(const std::wstring& source) : path(source) {}
    const std::wstring path;
    std::atomic<bool> finished{false};
    Status status = Status::unavailable;
};

void CALLBACK read_status(PTP_CALLBACK_INSTANCE callback, void* opaque) {
    std::unique_ptr<std::shared_ptr<StatusRequest>> handle(static_cast<std::shared_ptr<StatusRequest>*>(opaque));
    FreeLibraryWhenCallbackReturns(callback, module);
    auto& work = **handle;
    work.status = query_status(work.path.c_str());
    work.finished.store(true, std::memory_order_release);
}

class StatusPage final : public IShellExtInit, public IShellPropSheetExt {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (iid == IID_IUnknown || iid == __uuidof(IShellExtInit)) *result = static_cast<IShellExtInit*>(this);
        else if (iid == __uuidof(IShellPropSheetExt)) *result = static_cast<IShellPropSheetExt*>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return lifetime_.add_ref(); }
    ULONG STDMETHODCALLTYPE Release() override { return lifetime_.release(this); }

    HRESULT STDMETHODCALLTYPE Initialize(PCIDLIST_ABSOLUTE, IDataObject* data, HKEY) override try {
        if (!data) return E_INVALIDARG;
        FORMATETC format{CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
        STGMEDIUM storage{};
        const auto hr = data->GetData(&format, &storage);
        if (FAILED(hr)) return hr;
        std::unique_ptr<STGMEDIUM, decltype(&ReleaseStgMedium)> release(&storage, ReleaseStgMedium);
        const auto drop = static_cast<HDROP>(storage.hGlobal);
        if (DragQueryFileW(drop, 0xffffffff, nullptr, 0) != 1) return E_INVALIDARG;
        const UINT length = DragQueryFileW(drop, 0, nullptr, 0);
        if (!length) return E_INVALIDARG;
        std::wstring path(length + 1, L'\0');
        if (DragQueryFileW(drop, 0, path.data(), length + 1) != length || !on_panshfs(path.c_str())) return E_INVALIDARG;
        path.resize(length);
        path_ = std::move(path);
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }

    HRESULT STDMETHODCALLTYPE AddPages(LPFNADDPROPSHEETPAGE add, LPARAM cookie) override {
        if (path_.empty() || !add) return S_OK;
        PROPSHEETPAGEW details{};
        details.dwSize = sizeof(details);
        details.dwFlags = PSP_USETITLE | PSP_USECALLBACK;
        details.hInstance = module;
        details.pszTemplate = MAKEINTRESOURCEW(IDD_STATUS);
        details.pszTitle = L"PanshFS";
        details.pfnDlgProc = dialog;
        details.pfnCallback = retain;
        details.lParam = reinterpret_cast<LPARAM>(this);
        const auto page = CreatePropertySheetPageW(&details);
        if (page && !add(page, cookie)) DestroyPropertySheetPage(page);
        return page ? S_OK : E_FAIL;
    }
    HRESULT STDMETHODCALLTYPE ReplacePage(UINT, LPFNADDPROPSHEETPAGE, LPARAM) override { return E_NOTIMPL; }

private:
    static UINT CALLBACK retain(HWND, UINT event, PROPSHEETPAGEW* page) {
        auto* self = reinterpret_cast<StatusPage*>(page->lParam);
        if (event == PSPCB_ADDREF) self->AddRef();
        if (event == PSPCB_RELEASE) self->Release();
        return 1;
    }

    void refresh(HWND page) try {
        if (work_) return;
        SetDlgItemTextW(page, IDC_STATUS, L"正在检查…");
        SetDlgItemTextW(page, IDC_DETAIL, L"");
        work_ = std::make_shared<StatusRequest>(path_);
        auto task = std::make_unique<std::shared_ptr<StatusRequest>>(work_);
        HMODULE retained = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<PCWSTR>(&module), &retained) ||
            !TrySubmitThreadpoolCallback(read_status, task.get(), nullptr)) {
            if (retained) FreeLibrary(retained);
            work_.reset();
            show(page, Status::unavailable);
            return;
        }
        task.release();
        SetTimer(page, status_timer, 80, nullptr);
    } catch (const std::bad_alloc&) {
        work_.reset();
        show(page, Status::unavailable);
    }

    static void show(HWND page, Status status) {
        constexpr PCWSTR labels[]{L"暂不可用", L"明文", L"已锁定", L"已解锁"};
        constexpr PCWSTR details[]{L"请确认云盘已挂载，然后刷新。", L"云端保存的是明文。",
                                   L"云端保存的是密文，本机尚无匹配密钥。", L"云端保存的是密文，本机可直接打开。"};
        const auto index = static_cast<size_t>(status);
        SetDlgItemTextW(page, IDC_STATUS, labels[index]);
        SetDlgItemTextW(page, IDC_DETAIL, details[index]);
    }

    static INT_PTR CALLBACK dialog(HWND page, UINT message, WPARAM wparam, LPARAM lparam) {
        auto* self = reinterpret_cast<StatusPage*>(GetWindowLongPtrW(page, DWLP_USER));
        if (message == WM_INITDIALOG) {
            self = reinterpret_cast<StatusPage*>(reinterpret_cast<PROPSHEETPAGEW*>(lparam)->lParam);
            SetWindowLongPtrW(page, DWLP_USER, reinterpret_cast<LONG_PTR>(self));
            return TRUE;
        }
        if (!self) return FALSE;
        if (message == WM_NOTIFY && reinterpret_cast<NMHDR*>(lparam)->code == PSN_SETACTIVE) {
            self->refresh(page);
        } else if (message == WM_COMMAND && LOWORD(wparam) == IDC_REFRESH) {
            self->refresh(page);
        } else if (message == WM_TIMER && wparam == status_timer && self->work_ &&
                   self->work_->finished.load(std::memory_order_acquire)) {
            KillTimer(page, status_timer);
            show(page, self->work_->status);
            self->work_.reset();
        } else if (message == WM_DESTROY) {
            KillTimer(page, status_timer);
            self->work_.reset();
        }
        return FALSE;
    }

    Lifetime lifetime_;
    std::wstring path_;
    std::shared_ptr<StatusRequest> work_;
};

class UnlockedOverlay final : public IShellIconOverlayIdentifier {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (iid != IID_IUnknown && iid != __uuidof(IShellIconOverlayIdentifier)) return E_NOINTERFACE;
        *result = static_cast<IShellIconOverlayIdentifier*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return lifetime_.add_ref(); }
    ULONG STDMETHODCALLTYPE Release() override { return lifetime_.release(this); }

    HRESULT STDMETHODCALLTYPE GetOverlayInfo(PWSTR path, int count, int* index, DWORD* flags) override {
        if (count <= 0) return E_INVALIDARG;
        const DWORD length = GetModuleFileNameW(module, path, static_cast<DWORD>(count));
        if (length == 0 || length >= static_cast<DWORD>(count)) return E_FAIL;
        const auto* slash = wcsrchr(path, L'\\');
        if (!slash) return E_FAIL;
        const auto folder_length = static_cast<size_t>(slash - path + 1);
        constexpr WCHAR badge[] = L"unlocked-corner.ico";
        if (folder_length + std::size(badge) > static_cast<size_t>(count)) return E_FAIL;
        wcscpy_s(path + folder_length, static_cast<size_t>(count) - folder_length, badge);
        *index = 0;
        *flags = ISIOI_ICONFILE | ISIOI_ICONINDEX;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetPriority(int* priority) override {
        *priority = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE IsMemberOf(PCWSTR path, DWORD attributes) override {
        if (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_OFFLINE)) return S_FALSE;
        if (!on_panshfs(path)) return S_FALSE;
        // If Explorer omits the indexing bit, ask the mounted drive. Recently
        // listed items already have their metadata cached in the filesystem.
        if (attributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) return S_OK;
        return query_status(path) == Status::unlocked ? S_OK : S_FALSE;
    }

private:
    Lifetime lifetime_;
};

class Factory final : public IClassFactory {
public:
    explicit Factory(const GUID& clsid) : clsid_(clsid) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory) return E_NOINTERFACE;
        *result = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return lifetime_.add_ref(); }
    ULONG STDMETHODCALLTYPE Release() override { return lifetime_.release(this); }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        IUnknown* object = nullptr;
        if (clsid_ == root_verb.id) object = new (std::nothrow) Command(root_verb);
        else if (clsid_ == unlocked_overlay) object = new (std::nothrow) UnlockedOverlay();
        else object = static_cast<IShellExtInit*>(new (std::nothrow) StatusPage());
        if (!object) return E_OUTOFMEMORY;
        const auto hr = object->QueryInterface(iid, result);
        object->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) ++objects;
        else --objects;
        return S_OK;
    }

private:
    Lifetime lifetime_;
    GUID clsid_;
};
} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) module = instance;
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID id, REFIID iid, void** result) {
    if (!result) return E_POINTER;
    *result = nullptr;
    if (id != root_verb.id && id != status_page && id != unlocked_overlay) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new (std::nothrow) Factory(id);
    if (!factory) return E_OUTOFMEMORY;
    const auto hr = factory->QueryInterface(iid, result);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow() {
    return objects == 0 ? S_OK : S_FALSE;
}
