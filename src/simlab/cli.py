"""Command-line entry points for preparing and opening SOC investigations."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    """Expose only the active investigation commands."""

    from simlab.investigation import EXERCISE_LABELS

    parser = argparse.ArgumentParser(prog="simlab")
    commands = parser.add_subparsers(dest="command", required=True)

    tui = commands.add_parser("tui", help="Open the SOC investigation workspace.")
    tui.add_argument(
        "--project-root",
        default=Path.cwd(),
        type=Path,
        help="Project directory (default: current directory).",
    )
    tui.set_defaults(handler=_run_tui)

    web = commands.add_parser("web", help="Run the local investigation dashboard.")
    web.add_argument("--project-root", default=Path.cwd(), type=Path)
    web.add_argument("--output-root", type=Path)
    web.add_argument("--port", type=int, default=8765)
    web.set_defaults(handler=_run_web)

    prepare = commands.add_parser(
        "prepare",
        help="Prepare one investigation and collect actual Wazuh rule-test results.",
    )
    prepare.add_argument("exercise", choices=tuple(EXERCISE_LABELS))
    prepare.add_argument("--project-root", default=Path.cwd(), type=Path)
    prepare.add_argument("--output-root", type=Path)
    prepare.set_defaults(handler=_prepare_investigation)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run a SimLab command and return a process exit code."""

    arguments = build_parser().parse_args(argv)
    try:
        return arguments.handler(arguments)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _run_tui(arguments: argparse.Namespace) -> int:
    from simlab.tui import run_tui

    run_tui(arguments.project_root)
    return 0


def _run_web(arguments: argparse.Namespace) -> int:
    from simlab.dashboard import run_dashboard

    output_root = arguments.output_root or arguments.project_root / "outputs"
    run_dashboard(output_root, arguments.port, project_root=arguments.project_root)
    return 0


def _prepare_investigation(arguments: argparse.Namespace) -> int:
    from simlab.investigation import OFFLINE_EXERCISES
    from simlab.wazuh_evaluation import prepare_investigation

    output_root = arguments.output_root or arguments.project_root / "outputs"
    prepared = prepare_investigation(
        arguments.project_root, output_root, arguments.exercise
    )
    print(f"Case evidence: {prepared.case.path}")
    source = (
        " (recorded rule-test results)"
        if arguments.exercise in OFFLINE_EXERCISES
        else ""
    )
    print(f"Wazuh evaluation{source}: {prepared.evaluation_path}")
    print(
        f"Evidence: {prepared.case.manifest.event_count} events; "
        f"Wazuh {'spray ' if arguments.exercise == 'password-spray' else ''}"
        f"rule-test matches: {len(prepared.alerts)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
