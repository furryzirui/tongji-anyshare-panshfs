#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <wrl/client.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <cwchar>

using Microsoft::WRL::ComPtr;
using Clock = std::chrono::steady_clock;

HRESULT selection_for(PCWSTR path, IShellItemArray** result) {
    ComPtr<IShellItem> item;
    const HRESULT hr = SHCreateItemFromParsingName(path, nullptr, IID_PPV_ARGS(&item));
    if (FAILED(hr)) return hr;
    return SHCreateShellItemArrayFromShellItem(item.Get(), __uuidof(IShellItemArray), reinterpret_cast<void**>(result));
}

bool count_subcommands(IExplorerCommand* root, ULONG count) {
    ComPtr<IEnumExplorerCommand> children;
    if (FAILED(root->EnumSubCommands(&children))) return false;
    std::array<ComPtr<IExplorerCommand>, 5> verbs;
    ULONG received = 0;
    for (auto& verb : verbs) {
        if (children->Next(1, &verb, nullptr) != S_OK) break;
        PWSTR title = nullptr;
        HRESULT hr = verb->GetTitle(nullptr, &title);
        if (FAILED(hr) || !title || !*title) return false;
        CoTaskMemFree(title);
        ++received;
    }
    ComPtr<IEnumExplorerCommand> clone;
    return received == count && children->Reset() == S_OK && children->Clone(&clone) == S_OK && clone->Skip(count) == S_OK
        && clone->Skip(1) == S_FALSE;
}

int wmain(int argc, wchar_t* argv[]) {
    if ((argc < 4 || argc > 7 || argc == 6) || FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
    ComPtr<IShellItemArray> file, folder, local;
    if (FAILED(selection_for(argv[1], &file)) || FAILED(selection_for(argv[2], &folder)) ||
        FAILED(selection_for(argv[3], &local))) return 2;

    const auto started = Clock::now();
    CLSID id{};
    CLSIDFromString(L"{e99d8637-c74e-4f8f-9af7-eae4b30fb5ae}", &id);
    ComPtr<IExplorerCommand> command;
    HMODULE module = nullptr;
    HRESULT hr;
    if (argc >= 5) {
        module = LoadLibraryW(argv[4]);
        void* exported = module ? reinterpret_cast<void*>(GetProcAddress(module, "DllGetClassObject")) : nullptr;
        if (!exported) return 8;
        const auto get_class = reinterpret_cast<HRESULT (WINAPI*)(REFCLSID, REFIID, void**)>(exported);
        ComPtr<IClassFactory> factory;
        hr = get_class(id, IID_PPV_ARGS(&factory));
        if (SUCCEEDED(hr)) hr = factory->CreateInstance(nullptr, IID_PPV_ARGS(&command));
    } else {
        hr = CoCreateInstance(id, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&command));
    }
    if (FAILED(hr)) {
        std::printf("CoCreateInstance HRESULT 0x%08lX\n", static_cast<unsigned long>(hr));
        return 3;
    }
    const auto activated = Clock::now();
    EXPCMDSTATE state = ECS_HIDDEN;
    EXPCMDFLAGS flags = ECF_DEFAULT;
    if (FAILED(command->GetFlags(&flags)) || !(flags & ECF_HASSUBCOMMANDS)) return 4;
    if (FAILED(command->GetState(file.Get(), FALSE, &state)) || state != ECS_ENABLED ||
        !count_subcommands(command.Get(), 2)) return 5;
    if (FAILED(command->GetState(folder.Get(), FALSE, &state)) || state != ECS_ENABLED ||
        !count_subcommands(command.Get(), 1)) return 6;
    if (FAILED(command->GetState(local.Get(), FALSE, &state)) || state != ECS_HIDDEN) return 7;
    if (module) {
        CLSID overlay_id{};
        CLSIDFromString(L"{f5098638-f77c-46e1-86c0-a4555a17699d}", &overlay_id);
        void* exported = reinterpret_cast<void*>(GetProcAddress(module, "DllGetClassObject"));
        const auto get_class = reinterpret_cast<HRESULT (WINAPI*)(REFCLSID, REFIID, void**)>(exported);
        ComPtr<IClassFactory> factory;
        if (FAILED(get_class(overlay_id, IID_PPV_ARGS(&factory)))) return 9;
        ComPtr<IShellIconOverlayIdentifier> overlay;
        if (FAILED(factory->CreateInstance(nullptr, IID_PPV_ARGS(&overlay)))) return 9;
        WCHAR icon_path[MAX_PATH]{};
        int index = -1;
        DWORD icon_flags = 0;
        if (FAILED(overlay->GetOverlayInfo(icon_path, ARRAYSIZE(icon_path), &index, &icon_flags)) || index != 0 ||
            GetFileAttributesW(icon_path) == INVALID_FILE_ATTRIBUTES) return 10;
        if (overlay->IsMemberOf(argv[3], FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != S_FALSE) return 10;
        if (argc == 7 && (overlay->IsMemberOf(argv[5], 0) != S_OK ||
            overlay->IsMemberOf(argv[6], 0) != S_FALSE || overlay->IsMemberOf(argv[1], 0) != S_FALSE)) return 10;
    }
    const auto completed = Clock::now();

    using Ms = std::chrono::duration<double, std::milli>;
    std::printf("Native COM activation: %.2f ms; states and both submenus: %.2f ms\n",
                Ms(activated - started).count(), Ms(completed - activated).count());
    std::puts("Verified one menu class, two file actions, one folder action and scope limited to PanshFS.");
    command.Reset();
    local.Reset();
    folder.Reset();
    file.Reset();
    CoUninitialize();
    return 0;
}
