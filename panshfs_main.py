"""Single entrypoint for PanshFS (frozen exe and development runs)."""
import argparse
import multiprocessing
import os
import re


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="PanshFS")
    parser.add_argument("--fs", action="store_true", help="run the WinFsp filesystem")
    parser.add_argument("--tray", action="store_true", help="run the system tray")
    parser.add_argument("--share", nargs="?", const="", default=None,
                        help="open the share dialog (optional path)")
    parser.add_argument("--link-dl", nargs="?", const="", default=None,
                        help="open the share-link downloader (optional URL)")
    parser.add_argument("--keys", action="store_true", help="open encryption settings")
    parser.add_argument("--add-key-for", metavar="PATH", help="open Add Key in encryption settings for a file")
    parser.add_argument("--encrypt", metavar="PATH", help="encrypt a mounted file with a selected key")
    parser.add_argument("--decrypt", metavar="PATH", help="replace a mounted ciphertext with plaintext")
    parser.add_argument("--file-crypto", metavar="PATH", help="change a file's encryption")
    parser.add_argument("--open-encrypted", metavar="PATH", help="open an encrypted file from Explorer")
    association = parser.add_mutually_exclusive_group()
    association.add_argument("--register-file-type", action="store_true", help="register the .psfenc file type")
    association.add_argument("--unregister-file-type", action="store_true", help="remove the .psfenc file type")
    parser.add_argument("--mount", metavar="DRIVE", help="override the mounted drive letter")
    parser.add_argument("--login", action="store_true", help="open the login dialog")
    parser.add_argument("--stop", action="store_true", help="ask the filesystem to stop")
    parser.add_argument("--shutdown", action="store_true", help="alias for --stop")
    parser.add_argument("--exit-app", action="store_true", help="close the tray and unmount before updating")
    parser.add_argument("--source", default="", help="share dialog source")
    args, _unknown = parser.parse_known_args(argv)

    file_context = args.add_key_for or args.open_encrypted or args.file_crypto or args.encrypt or args.decrypt
    if file_context and not args.mount:
        from pathlib import PureWindowsPath

        drive = PureWindowsPath(file_context).drive
        if re.fullmatch(r"[A-Za-z]:", drive):
            args.mount = drive
    if args.mount:
        if not re.fullmatch(r"[A-Za-z]:", args.mount):
            parser.error("--mount must be a drive letter, such as P:")
        os.environ["PANSHFS_MOUNT"] = args.mount.upper()

    if args.register_file_type or args.unregister_file_type:
        import pansh_file_association
        if args.register_file_type:
            pansh_file_association.register()
        else:
            pansh_file_association.unregister()
        return 0

    if args.fs:
        from panshfs import main as run
        return run()

    if args.share is not None:
        from pansh_ui.share_dialog import main as run
        run([args.share, "--source", args.source or "explorer"])
        return 0

    if args.link_dl is not None:
        from pansh_ui.link_download_dialog import main as run
        run([args.link_dl] if args.link_dl else [])
        return 0

    if args.keys or args.add_key_for:
        from pansh_ui.keys_dialog import main as run

        run(add_for=args.add_key_for)
        return 0

    if args.file_crypto or args.open_encrypted or args.encrypt or args.decrypt:
        from pansh_ui.file_crypto_dialog import main as run
        run(args.file_crypto or args.open_encrypted or args.encrypt or args.decrypt,
            prefer_plain=bool(args.decrypt or args.open_encrypted))
        return 0

    if args.login:
        from pansh_ui.login_dialog import main as run
        run([])
        return 0

    if args.stop or args.shutdown:
        import pansh_paths
        pansh_paths.request_stop()
        return 0

    if args.exit_app:
        import pansh_paths
        if not pansh_paths.request_stop(pansh_paths.TRAY_EXIT_EVENT_NAME):
            pansh_paths.request_stop()
        return 0

    from panshfs_tray import main as run
    run()
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
