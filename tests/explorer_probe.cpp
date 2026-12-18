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
    const bool baseline = argc == 5 && std::wcscmp(argv[4], L"baseline") == 0;
    if ((argc != 4 && !baseline) || FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
    ComPtr<IShellItemArray> file, folder, local;
    if (FAILED(selection_for(argv[1], &file)) || FAILED(selection_for(argv[2], &folder)) ||
        FAILED(selection_for(argv[3], &local))) return 2;

    const auto started = Clock::now();
    if (baseline) {
        constexpr PCWSTR old_commands[]{L"{db00d7d7-6c64-422c-94b2-d22838d14b24}", L"{8ac8b16c-a603-4419-8135-4adfaffd9ff2}",
                                        L"{6bdb24c0-352f-4ef7-b67f-f4271272d863}", L"{04c78a3a-26ce-463c-bc3d-cd387b1e157f}"};
        for (auto text : old_commands) {
            CLSID id{};
            CLSIDFromString(text, &id);
            ComPtr<IExplorerCommand> command;
            if (FAILED(CoCreateInstance(id, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&command)))) return 3;
            EXPCMDSTATE state{};
            if (FAILED(command->GetState(file.Get(), FALSE, &state)) || state != ECS_ENABLED) return 5;
        }
        std::printf("Four old commands: %.2f ms\n", std::chrono::duration<double, std::milli>(Clock::now() - started).count());
        return 0;
    }
    CLSID id{};
    CLSIDFromString(L"{e99d8637-c74e-4f8f-9af7-eae4b30fb5ae}", &id);
    ComPtr<IExplorerCommand> command;
    HRESULT hr = CoCreateInstance(id, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&command));
    if (FAILED(hr)) {
        std::printf("CoCreateInstance HRESULT 0x%08lX\n", static_cast<unsigned long>(hr));
        return 3;
    }
    const auto activated = Clock::now();
    EXPCMDSTATE state = ECS_HIDDEN;
    EXPCMDFLAGS flags = ECF_DEFAULT;
    if (FAILED(command->GetFlags(&flags)) || !(flags & ECF_HASSUBCOMMANDS)) return 4;
    if (FAILED(command->GetState(file.Get(), FALSE, &state)) || state != ECS_ENABLED ||
        !count_subcommands(command.Get(), 4)) return 5;
    if (FAILED(command->GetState(folder.Get(), FALSE, &state)) || state != ECS_ENABLED ||
        !count_subcommands(command.Get(), 2)) return 6;
    if (FAILED(command->GetState(local.Get(), FALSE, &state)) || state != ECS_HIDDEN) return 7;
    const auto completed = Clock::now();

    using Ms = std::chrono::duration<double, std::milli>;
    std::printf("Native COM activation: %.2f ms; states and both submenus: %.2f ms\n",
                Ms(activated - started).count(), Ms(completed - activated).count());
    std::puts("Verified one menu class, four file actions, two folder actions and scope limited to PanshFS.");
    command.Reset();
    local.Reset();
    folder.Reset();
    file.Reset();
    CoUninitialize();
    return 0;
}
