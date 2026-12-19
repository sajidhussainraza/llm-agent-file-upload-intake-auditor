#!/usr/bin/env python3
"""LLM Agent File Upload Intake Security Auditor.

Audits a declared JSON posture for the file-upload intake path of an LLM
agent: the controls that should run before an uploaded document is parsed,
extracted and fed into a model context. Dependency-free, offline, and
read-only: it never opens uploaded files, calls an LLM API, or touches
the network.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

CHECKS = [
    # key, severity, weight, finding, remediation
    ("malware_scan_before_parse", "critical", 18,
     "No malware scan before parsing",
     "Scan every upload with an AV / sandbox verdict before any parser opens it."),
    ("magic_byte_type_validation", "critical", 16,
     "File type trusted from extension or MIME header",
     "Validate magic bytes against an allowlist; never trust the filename or Content-Type."),
    ("extracted_text_injection_scan", "critical", 16,
     "Extracted text reaches the model unscanned",
     "Scan extracted text for prompt-injection patterns and treat it as untrusted data, not instructions."),
    ("sandboxed_extraction", "high", 12,
     "Document extraction runs unsandboxed",
     "Parse documents in an isolated, network-denied sandbox with CPU and memory limits."),
    ("size_and_page_limits", "high", 10,
     "No upload size or page-count limits",
     "Cap file size, page count and extracted-token count to stop parser and cost exhaustion."),
    ("quarantine_on_suspicion", "high", 8,
     "Suspicious uploads are not quarantined",
     "Quarantine flagged files for review instead of processing or silently dropping them."),
    ("metadata_stripping", "medium", 7,
     "Document metadata is passed through unstripped",
     "Strip author, revision and embedded-object metadata before text reaches the model."),
    ("per_user_upload_rate_limit", "medium", 7,
     "No per-user upload rate limit",
     "Rate-limit uploads per user and alert on burst patterns."),
    ("intake_audit_logging", "medium", 6,
     "No audit log of intake decisions",
     "Log file hash, verdicts and model-context use so an incident can be reconstructed."),
]

CRITICALITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    app_id: str
    key: str
    severity: str
    weight: int
    finding: str
    remediation: str


def grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def verdict(score: float) -> str:
    if score >= 90:
        return "HARDENED"
    if score >= 75:
        return "SUPERVISED"
    if score >= 60:
        return "EXPOSED"
    if score >= 40:
        return "UNGUARDED"
    return "CRITICAL"


def audit(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("top level must be a JSON object")
    apps = data.get("llm_apps")
    if not isinstance(apps, list) or not apps:
        raise ValueError("'llm_apps' must be a non-empty list")
    organization = str(data.get("organization", "Unknown organization"))

    app_results = []
    findings: list[Finding] = []
    weighted_total = 0.0
    weight_sum = 0

    for app in apps:
        if not isinstance(app, dict) or not app.get("id"):
            raise ValueError("each app must be an object with an 'id'")
        app_id = str(app["id"])
        criticality = str(app.get("criticality", "medium")).lower()
        if criticality not in CRITICALITY_WEIGHT:
            raise ValueError(f"app '{app_id}': criticality must be one of {sorted(CRITICALITY_WEIGHT)}")
        earned = 0
        for key, severity, weight, finding, remediation in CHECKS:
            value = app.get(key, False)
            if not isinstance(value, bool):
                raise ValueError(f"app '{app_id}': '{key}' must be true or false")
            if value:
                earned += weight
            else:
                findings.append(Finding(app_id, key, severity, weight, finding, remediation))
        score = float(earned)  # weights sum to 100
        cw = CRITICALITY_WEIGHT[criticality]
        weighted_total += score * cw
        weight_sum += cw
        app_results.append({
            "id": app_id,
            "criticality": criticality,
            "score": score,
            "grade": grade(score),
            "verdict": verdict(score),
        })

    overall = round(weighted_total / weight_sum, 2) if weight_sum else 0.0
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.weight, f.app_id, f.key))
    return {
        "organization": organization,
        "overall_score": overall,
        "grade": grade(overall),
        "verdict": verdict(overall),
        "apps": app_results,
        "findings": [vars(f) for f in findings],
    }


def render_text(result: dict) -> str:
    lines = [
        "LLM Agent File Upload Intake Security Auditor",
        f"Organization: {result['organization']}",
        f"Overall score: {result['overall_score']:.2f}/100  Grade: {result['grade']}  Verdict: {result['verdict']}",
        "",
        "Apps:",
    ]
    for app in result["apps"]:
        lines.append(f"  {app['id']} [{app['criticality']}] {app['score']:.0f}/100 {app['grade']} {app['verdict']}")
    lines.append("")
    if result["findings"]:
        lines.append(f"Findings ({len(result['findings'])}), most severe first:")
        for f in result["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['app_id']}: {f['finding']} (weight {f['weight']})")
            lines.append(f"      Fix: {f['remediation']}")
    else:
        lines.append("Findings: none. Every declared intake control is in place.")
    return "\n".join(lines) + "\n"


def render_csv(result: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["app_id", "key", "severity", "weight", "finding", "remediation"])
    for f in result["findings"]:
        writer.writerow([f["app_id"], f["key"], f["severity"], f["weight"], f["finding"], f["remediation"]])
    return buf.getvalue()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="JSON file declaring the upload-intake posture")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    parser.add_argument("--output", help="write the report to this file instead of stdout")
    parser.add_argument("--fail-below", type=float, metavar="SCORE",
                        help="exit 1 if the overall score is below SCORE (for CI gating)")
    args = parser.parse_args(argv)

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        result = audit(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        report = json.dumps(result, indent=2) + "\n"
    elif args.format == "csv":
        report = render_csv(result)
    else:
        report = render_text(result)

    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(report)

    if args.fail_below is not None and result["overall_score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
