#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wrl/client.h>

#include <atomic>
#include <cwctype>
#include <iterator>
#include <memory>
#include <new>
#include <string>

using Microsoft::WRL::ComPtr;

namespace {
HMODULE module = nullptr;
std::atomic<long> objects{0};
constexpr DWORD encrypted_attribute = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
constexpr WCHAR mount_prefix[] = L"Local\\PanshFS_Mount_";

struct Verb {
    GUID id;
    PCWSTR title;
    PCWSTR argument;
};

constexpr Verb verbs[] = {
    {{0xdb00d7d7, 0x6c64, 0x422c, {0x94, 0xb2, 0xd2, 0x28, 0x38, 0xd1, 0x4b, 0x24}},
     L"加密 / 更换密钥…", L"--encrypt"},
    {{0x8ac8b16c, 0xa603, 0x4419, {0x81, 0x35, 0x4a, 0xdf, 0xaf, 0xfd, 0x9f, 0xf2}},
     L"解密…", L"--decrypt"},
    {{0x6bdb24c0, 0x352f, 0x4ef7, {0xb6, 0x7f, 0xf4, 0x27, 0x12, 0x72, 0xd8, 0x63}},
     L"加密设置…", L"--keys"},
    {{0x04c78a3a, 0x26ce, 0x463c, {0xbc, 0x3d, 0xcd, 0x38, 0x7b, 0x1e, 0x15, 0x7f}},
     L"分享…", L"--share"},
};

constexpr GUID lock_overlay{0xf5098638, 0xf77c, 0x46e1, {0x86, 0xc0, 0xa4, 0x55, 0x5a, 0x17, 0x69, 0x9d}};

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

std::wstring selected_path(IShellItemArray* items) {
    DWORD count = 0;
    if (!items || FAILED(items->GetCount(&count)) || count != 1) {
        return {};
    }
    ComPtr<IShellItem> item;
    PWSTR path = nullptr;
    if (FAILED(items->GetItemAt(0, &item)) || FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
        return {};
    }
    std::wstring result(path);
    CoTaskMemFree(path);
    return on_panshfs(result.c_str()) ? result : std::wstring{};
}

std::wstring app_executable() {
    PWSTR local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &local))) return {};
    std::unique_ptr<WCHAR, decltype(&CoTaskMemFree)> holder(local, CoTaskMemFree);
    std::wstring executable(local);
    executable.append(L"\\Programs\\PanshFS Test\\PanshFS.exe");
    return executable;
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
        const auto path = app_executable();
        if (path.empty()) return E_FAIL;
        return SHStrDupW((path + L",0").c_str(), icon);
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
        const auto path = selected_path(items);
        *state = path.empty() ? ECS_HIDDEN : ECS_ENABLED;
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items, IBindCtx*) override try {
        const auto path = selected_path(items);
        if (path.empty()) return E_INVALIDARG;
        const auto executable = app_executable();
        if (executable.empty()) return E_FAIL;
        std::wstring command = quote(executable) + L" " + verb_.argument;
        if (&verb_ != &verbs[2]) command += L" " + quote(path) + L" --mount " + path.substr(0, 2);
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
        *flags = ECF_DEFAULT;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** commands) override {
        *commands = nullptr;
        return E_NOTIMPL;
    }

private:
    Lifetime lifetime_;
    const Verb& verb_;
};

class LockOverlay final : public IShellIconOverlayIdentifier {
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
    HRESULT STDMETHODCALLTYPE GetOverlayInfo(PWSTR icon_path, int count, int* index, DWORD* flags) override {
        if (count <= 0) return E_INVALIDARG;
        const DWORD length = GetModuleFileNameW(module, icon_path, count);
        if (!length || length >= static_cast<DWORD>(count)) return E_FAIL;
        *index = 0;
        *flags = ISIOI_ICONFILE | ISIOI_ICONINDEX;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetPriority(int* priority) override {
        *priority = 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE IsMemberOf(PCWSTR path, DWORD attributes) override {
        if (!on_panshfs(path) || attributes & FILE_ATTRIBUTE_DIRECTORY) return S_FALSE;
        if (!(attributes & encrypted_attribute)) attributes = GetFileAttributesW(path);
        return attributes != INVALID_FILE_ATTRIBUTES && (attributes & encrypted_attribute) ? S_OK : S_FALSE;
    }

private:
    Lifetime lifetime_;
};

class Factory final : public IClassFactory {
public:
    explicit Factory(const Verb* verb) : verb_(verb) {}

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
        IUnknown* object = verb_ ? static_cast<IExplorerCommand*>(new (std::nothrow) Command(*verb_))
                                : static_cast<IUnknown*>(new (std::nothrow) LockOverlay());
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
    const Verb* verb_;
};
} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) module = instance;
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID id, REFIID iid, void** result) {
    if (!result) return E_POINTER;
    *result = nullptr;
    const Verb* selected = nullptr;
    for (const auto& verb : verbs) {
        if (verb.id == id) {
            selected = &verb;
            break;
        }
    }
    if (!selected && id != lock_overlay) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new (std::nothrow) Factory(selected);
    if (!factory) return E_OUTOFMEMORY;
    const auto hr = factory->QueryInterface(iid, result);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow() {
    return objects == 0 ? S_OK : S_FALSE;
}
