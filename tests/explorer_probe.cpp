#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <wrl/client.h>

#include <array>
#include <cstdio>
#include <cwchar>

using Microsoft::WRL::ComPtr;

int wmain(int argc, wchar_t* argv[]) {
    const bool invoke = argc == 4 && std::wcscmp(argv[3], L"invoke") == 0;
    if ((argc != 3 && !invoke) || FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
    const std::array<PCWSTR, 4> commands{
        L"{db00d7d7-6c64-422c-94b2-d22838d14b24}",
        L"{8ac8b16c-a603-4419-8135-4adfaffd9ff2}",
        L"{6bdb24c0-352f-4ef7-b67f-f4271272d863}",
        L"{04c78a3a-26ce-463c-bc3d-cd387b1e157f}",
    };
    ComPtr<IShellItem> encrypted, plain;
    ComPtr<IShellItemArray> encrypted_selection, plain_selection;
    HRESULT hr = SHCreateItemFromParsingName(argv[1], nullptr, IID_PPV_ARGS(&encrypted));
    if (SUCCEEDED(hr)) hr = SHCreateItemFromParsingName(argv[2], nullptr, IID_PPV_ARGS(&plain));
    if (SUCCEEDED(hr)) hr = SHCreateShellItemArrayFromShellItem(encrypted.Get(), IID_PPV_ARGS(&encrypted_selection));
    if (SUCCEEDED(hr)) hr = SHCreateShellItemArrayFromShellItem(plain.Get(), IID_PPV_ARGS(&plain_selection));
    if (FAILED(hr)) {
        std::printf("Selection HRESULT 0x%08lX\n", static_cast<unsigned long>(hr));
        return 2;
    }

    for (const auto& id : commands) {
        CLSID clsid{};
        CLSIDFromString(id, &clsid);
        ComPtr<IExplorerCommand> command;
        hr = CoCreateInstance(clsid, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&command));
        if (FAILED(hr)) {
            std::printf("CoCreateInstance HRESULT 0x%08lX\n", static_cast<unsigned long>(hr));
            return 3;
        }
        EXPCMDSTATE state = ECS_HIDDEN;
        hr = command->GetState(encrypted_selection.Get(), TRUE, &state);
        if (FAILED(hr) || state != ECS_ENABLED) return 4;
        PWSTR title = nullptr;
        hr = command->GetTitle(encrypted_selection.Get(), &title);
        if (FAILED(hr) || !title || !*title) return 5;
        CoTaskMemFree(title);
        if (invoke && FAILED(command->Invoke(encrypted_selection.Get(), nullptr))) return 9;
    }
    std::puts("Windows activated all four packaged Explorer commands.");

    CLSID overlay_id{};
    CLSIDFromString(L"{f5098638-f77c-46e1-86c0-a4555a17699d}", &overlay_id);
    ComPtr<IShellIconOverlayIdentifier> overlay;
    hr = CoCreateInstance(overlay_id, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&overlay));
    if (FAILED(hr)) {
        std::printf("Overlay HRESULT 0x%08lX\n", static_cast<unsigned long>(hr));
        return 6;
    }
    WCHAR icon_path[MAX_PATH]{};
    int index = -1;
    DWORD flags = 0;
    if (overlay->GetOverlayInfo(icon_path, ARRAYSIZE(icon_path), &index, &flags) != S_OK || index != 0) return 7;
    if (overlay->IsMemberOf(argv[1], GetFileAttributesW(argv[1])) != S_OK ||
        overlay->IsMemberOf(argv[2], GetFileAttributesW(argv[2])) != S_FALSE) return 8;
    std::puts("The lock overlay distinguished encrypted and plaintext files.");
    return 0;
}
