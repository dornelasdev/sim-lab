"""Serve the local dashboard for SimLab investigations."""

import json
import re
import sys
from contextlib import suppress
from datetime import UTC, timedelta
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from urllib.parse import parse_qs

from pydantic import ValidationError

from simlab.assessment import (
    DISPOSITION_LABELS,
    NOTE_LABELS,
    AssessmentNotes,
    SavedAssessment,
    load_assessment,
    load_latest_assessment,
    render_assessment_report,
    save_assessment,
)
from simlab.investigation import (
    EXERCISE_LABELS,
    ExerciseId,
    context_record_pivot,
    evidence_account,
    evidence_source_ip,
    filter_investigation_evidence,
    find_case_path,
    parse_investigation_event_id,
    parse_investigation_time,
)
from simlab.investigation_guidance import event_notes, investigation_context
from simlab.linux_evidence import LinuxCorporateEnvironment
from simlab.network_evidence import SegmentedCorporateEnvironment
from simlab.wazuh_evaluation import (
    SavedInvestigation,
    earlier_activity_boundary,
    load_saved_investigation,
    prepare_investigation,
)

_ASSETS = Path(__file__).with_name("dashboard_assets")
_STATIC = {
    "/": ("index.html", "text/html"),
    "/dashboard.css": ("dashboard.css", "text/css"),
    "/dashboard.js": ("dashboard.js", "text/javascript"),
}
_CASE_ID = re.compile(r"case-[a-f0-9]{64}")
_EVALUATION_ID = re.compile(r"evaluation-[a-f0-9]{64}")
_ASSESSMENT_ID = re.compile(r"assessment-[a-f0-9]{64}")
_PATH = re.compile(
    rf"/api/investigations/({_CASE_ID.pattern})/({_EVALUATION_ID.pattern})"
    rf"(?:/(evidence|assessment|report/({_ASSESSMENT_ID.pattern})))?"
)


class _DashboardState:
    def __init__(self, project_root: Path, output_root: Path) -> None:
        self.project_root = project_root.resolve()
        self.output_root = output_root.resolve()
        self.save_lock = Lock()
        self._prepare_lock = Lock()
        self._worker: Thread | None = None
        self._preparation: dict = {"state": "idle"}

    def preparation(self) -> dict:
        with self._prepare_lock:
            return {**self._preparation, "exercises": EXERCISE_LABELS}

    def start_preparation(self, exercise: ExerciseId = "password-spray") -> dict | None:
        with self._prepare_lock:
            if self._worker is not None and self._worker.is_alive():
                return None
            self._preparation = {"state": "running"}
            self._worker = Thread(target=self._prepare, args=(exercise,), daemon=False)
            self._worker.start()
            return self._preparation.copy()

    def _prepare(self, exercise: ExerciseId) -> None:
        try:
            prepared = prepare_investigation(
                self.project_root, self.output_root, exercise
            )
            investigation = {
                "case_id": prepared.case.manifest.case_id,
                "evaluation_id": prepared.evaluation_path.name,
                "title": prepared.case.manifest.title,
            }
            result = {"state": "ready", "investigation": investigation}
        except Exception as error:
            # Surface the existing evaluator's failure to the browser.
            result = {"state": "failed", "error": str(error)}
        with self._prepare_lock:
            self._preparation = result


def _load(root: Path, case_id: str, evaluation_id: str) -> SavedInvestigation:
    case = find_case_path(root, case_id)
    evaluation = root / "evaluations" / case_id / evaluation_id
    return load_saved_investigation(case, evaluation)


def _summary(investigation: SavedInvestigation) -> dict:
    manifest = investigation.case.manifest
    detected_at = max(
        (alert.detected_at for alert in investigation.alerts), default=None
    )
    return {
        "case_id": manifest.case_id,
        "evaluation_id": investigation.evaluation_path.name,
        "title": manifest.title,
        "exercise_id": manifest.exercise_id,
        "exercise_label": EXERCISE_LABELS[manifest.exercise_id],
        "detected_at": detected_at.astimezone(UTC).isoformat() if detected_at else None,
        "match_count": len(investigation.alerts),
    }


def _catalog(root: Path) -> dict:
    investigations = []
    skipped = 0
    for path in (root / "evaluations").glob("case-*/evaluation-*"):
        case_id, evaluation_id = path.parent.name, path.name
        if not (
            _CASE_ID.fullmatch(case_id) and _EVALUATION_ID.fullmatch(evaluation_id)
        ):
            continue
        try:
            investigations.append(_summary(_load(root, case_id, evaluation_id)))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            skipped += 1
    investigations.sort(
        key=lambda item: (item["detected_at"] or "", item["evaluation_id"]),
        reverse=True,
    )
    return {"investigations": investigations, "skipped": skipped}


def _detail(investigation: SavedInvestigation) -> dict:
    case = investigation.case
    pivot_id, pivot_label = context_record_pivot(case.manifest.exercise_id)
    evaluated = {
        result.event_instance_id
        for window in investigation.windows
        for result in window.results
    }
    evidence = []
    for item in case.evidence:
        address, derived = evidence_source_ip(case, item)
        evidence.append(
            {
                "id": item.event_instance_id,
                "event_id": item.event.event_id,
                "record_id": item.event.record_id,
                "host": item.event.computer,
                "channel": item.event.channel,
                "system_process_id": getattr(item.event, "process_id", None),
                "occurred_at": item.event.occurred_at.astimezone(UTC).isoformat(),
                "account": evidence_account(item),
                "source_ip": address,
                "source_ip_derived": derived,
                "evaluated": item.event_instance_id in evaluated,
                "fields": item.event.data.model_dump(mode="json", by_alias=True),
                "provenance": item.field_provenance.model_dump(mode="json"),
            }
        )
    source_by_id = {item["id"]: item["source_ip"] for item in evidence}
    alerts = []
    for alert in investigation.alerts:
        sources = {source_by_id[reference] for reference in alert.supporting_event_ids}
        earlier_than = earlier_activity_boundary(investigation, alert) - timedelta(
            microseconds=1
        )
        alerts.append(
            {
                **alert.model_dump(mode="json"),
                "source_ip": next(iter(sources)) if len(sources) == 1 else "",
                "earlier_through": earlier_than.astimezone(UTC).isoformat(),
                "has_earlier_activity": (
                    case.manifest.evidence_started_at <= earlier_than
                ),
            }
        )
    return {
        **_summary(investigation),
        "environment": case.environment.name,
        "has_firewall_evidence": isinstance(
            case.environment, SegmentedCorporateEnvironment
        ),
        "has_linux_evidence": isinstance(case.environment, LinuxCorporateEnvironment),
        "manager_version": investigation.manager_version,
        "evaluated_count": len(evaluated),
        "limitations": case.manifest.limitations,
        "alerts": alerts,
        "evidence": evidence,
        "context": investigation_context(investigation),
        "context_pivot": {"event_id": pivot_id, "label": pivot_label},
        "event_notes": event_notes(investigation),
        "note_labels": NOTE_LABELS,
        "disposition_labels": DISPOSITION_LABELS,
    }


def _snapshot(saved: SavedAssessment | None) -> dict | None:
    return saved.assessment.model_dump(mode="json") if saved is not None else None


def _filter(investigation: SavedInvestigation, query: str) -> dict:
    params = parse_qs(query, keep_blank_values=True, max_num_fields=6)
    values = {name: entries[-1] for name, entries in params.items()}
    started = parse_investigation_time(values.get("from", ""), investigation.case)
    ended = parse_investigation_time(values.get("to", ""), investigation.case)
    event_id = values.get("event_id")
    evidence = filter_investigation_evidence(
        investigation.case,
        account=values.get("account", ""),
        host=values.get("host", ""),
        source_ip=values.get("source_ip", ""),
        event_id=parse_investigation_event_id(event_id or ""),
        started_at=started,
        ended_at=ended,
    )
    manifest = investigation.case.manifest
    first, last = manifest.evidence_started_at, manifest.evidence_ended_at
    return {
        "event_ids": [item.event_instance_id for item in evidence],
        "outside_coverage": bool(
            (started and not first <= started <= last)
            or (ended and not first <= ended <= last)
        ),
    }


class _DashboardHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, state: _DashboardState, **kwargs):
        self.state = state
        super().__init__(*args, **kwargs)

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.server.server_address[1]}"

    def do_GET(self) -> None:
        if self.headers.get("Host") != self.host:
            self._json(HTTPStatus.FORBIDDEN, {"error": "Use the local dashboard URL."})
            return
        path, _, query = self.path.partition("?")
        if path in _STATIC:
            filename, content_type = _STATIC[path]
            self._send(HTTPStatus.OK, content_type, (_ASSETS / filename).read_bytes())
        elif path == "/api/investigations":
            self._json(HTTPStatus.OK, _catalog(self.state.output_root))
        elif path == "/api/preparation":
            self._json(HTTPStatus.OK, self.state.preparation())
        else:
            self._investigation(path, query)

    def _investigation(self, path: str, query: str) -> None:
        match = _PATH.fullmatch(path)
        if match is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
            return
        case_id, evaluation_id, action, report_id = match.groups()
        try:
            investigation = _load(self.state.output_root, case_id, evaluation_id)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._json(
                HTTPStatus.CONFLICT,
                {"error": "This investigation is missing or failed verification."},
            )
            return
        try:
            if action == "evidence":
                data = _filter(investigation, query)
            elif report_id is not None:
                reports = self.state.output_root / "reports" / case_id / evaluation_id
                saved = load_assessment(reports / report_id, investigation)
                data = {
                    "markdown": render_assessment_report(
                        saved.assessment, investigation
                    )
                }
            elif action == "assessment":
                saved = load_latest_assessment(investigation, self.state.output_root)
                data = {"assessment": _snapshot(saved)}
            else:
                data = _detail(investigation)
        except (OSError, ValueError) as error:
            status = (
                HTTPStatus.BAD_REQUEST if action == "evidence" else HTTPStatus.CONFLICT
            )
            self._json(status, {"error": str(error)})
            return
        self._json(HTTPStatus.OK, data)

    def do_POST(self) -> None:
        if (
            self.headers.get("Host") != self.host
            or self.headers.get("Origin") != f"http://{self.host}"
        ):
            self._json(HTTPStatus.FORBIDDEN, {"error": "Use the local dashboard URL."})
            return
        match = _PATH.fullmatch(self.path)
        if self.path != "/api/preparation" and not (match and match[3] == "assessment"):
            self._json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if (
                not 0 < length <= 512_000
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("Transfer-Encoding") is not None
            ):
                raise ValueError
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Expected a JSON object."})
            return
        if self.path == "/api/preparation":
            exercise = data.get("exercise", "password-spray")
            if not isinstance(exercise, str) or exercise not in EXERCISE_LABELS:
                self._json(
                    HTTPStatus.BAD_REQUEST, {"error": "Choose a valid exercise."}
                )
                return
            result = self.state.start_preparation(exercise)
            if result is None:
                self._json(
                    HTTPStatus.CONFLICT, {"error": "Preparation is already running."}
                )
            else:
                self._json(HTTPStatus.ACCEPTED, result)
        elif match is not None:
            self._save(match[1], match[2], data)

    def _save(self, case_id: str, evaluation_id: str, data: dict) -> None:
        selected = data.get("selected_event_ids")
        if not isinstance(selected, list) or not all(
            isinstance(value, str) for value in selected
        ):
            self._json(
                HTTPStatus.BAD_REQUEST, {"error": "Expected evidence references."}
            )
            return
        try:
            notes = AssessmentNotes.model_validate(data.get("notes"))
        except ValidationError as error:
            labels = ", ".join(
                NOTE_LABELS.get(str(entry["loc"][0]), "Disposition")
                if entry["loc"]
                else "Assessment"
                for entry in error.errors()
            )
            self._json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": f"Check {labels}. "
                    "Each note must contain 1–12000 characters."
                },
            )
            return
        try:
            with self.state.save_lock:
                root = self.state.output_root
                investigation = _load(root, case_id, evaluation_id)
                latest = load_latest_assessment(investigation, root)
                latest_id = latest.assessment.assessment_id if latest else None
                if data.get("base_id") != latest_id:
                    self._json(
                        HTTPStatus.CONFLICT,
                        {
                            "error": "A newer assessment is available. "
                            "Load it before saving."
                        },
                    )
                    return
                saved = save_assessment(investigation, root, notes, set(selected))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            self._json(HTTPStatus.CONFLICT, {"error": str(error)})
            return
        self._json(HTTPStatus.CREATED, {"assessment": _snapshot(saved)})

    def _json(self, status: HTTPStatus, data: dict) -> None:
        self._send(status, "application/json", json.dumps(data).encode())

    def _send(self, status: HTTPStatus, media_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{media_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)


def run_dashboard(
    output_root: Path, port: int = 8765, *, project_root: Path | None = None
) -> None:
    """Listen only on IPv4 loopback until interrupted."""
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    state = _DashboardState(project_root or Path.cwd(), output_root)
    handler = partial(_DashboardHandler, state=state)
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        if sys.stdout.isatty():
            # OSC 8 makes the visible URL clickable in supporting terminals.
            url = f"\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\"
        print(f"SimLab dashboard: {url}", flush=True)
        with suppress(KeyboardInterrupt):
            server.serve_forever()
