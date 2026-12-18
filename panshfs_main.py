"""Single entrypoint for PanshFS (frozen exe and development runs)."""
import argparse
import multiprocessing


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="PanshFS")
    parser.add_argument("--fs", action="store_true", help="run the WinFsp filesystem")
    parser.add_argument("--tray", action="store_true", help="run the system tray")
    parser.add_argument("--share", nargs="?", const="", default=None,
                        help="open the share dialog (optional path)")
    parser.add_argument("--link-dl", nargs="?", const="", default=None,
                        help="open the share-link downloader (optional URL)")
    parser.add_argument("--vault", action="store_true", help="open the vault manager dialog")
    parser.add_argument("--login", action="store_true", help="open the login dialog")
    parser.add_argument("--stop", action="store_true", help="ask the filesystem to stop")
    parser.add_argument("--shutdown", action="store_true", help="alias for --stop")
    parser.add_argument("--source", default="", help="share dialog source")
    args, _unknown = parser.parse_known_args(argv)

    if args.fs:
        from panshfs import main as run
        return run()

    if args.share is not None:
        from share_dialog import main as run
        run([args.share, "--source", args.source or "explorer"])
        return 0

    if args.link_dl is not None:
        from link_download_dialog import main as run
        run([args.link_dl] if args.link_dl else [])
        return 0

    if args.vault:
        from vault_dialog import main as run
        run([])
        return 0

    if args.login:
        from login_dialog import main as run
        run([])
        return 0

    if args.stop or args.shutdown:
        import pansh_paths
        pansh_paths.request_stop()
        return 0

    from panshfs_tray import main as run
    run()
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
