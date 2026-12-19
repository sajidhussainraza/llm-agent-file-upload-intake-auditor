<p align="center"><img src="assets/banner.svg" alt="LLM Agent File Upload Intake Security Auditor" width="100%"></p>

<h1 align="center">LLM Agent File Upload Intake Security Auditor</h1>

<p align="center"><strong>Audit the file-upload intake path of an LLM agent before an uploaded document reaches the model: malware scanning, magic-byte type validation, sandboxed extraction, prompt-injection scanning of extracted text, quarantine and audit logging. Dependency-free Python CLI.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

"Chat with your documents" is now a standard feature, and every upload is
an attack surface twice over: a malicious file can exploit the parser
that extracts it, and the extracted text itself can carry prompt
injection straight into the model context. Most teams check one of those
and forget the other. This tool turns your declared intake controls into
a scored, ranked fix list you can gate in CI.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON posture file you declare: it never opens uploaded files,
> connects to a live system, calls an LLM API, or touches the network,
> and has no network code at all. All shipped samples are synthetic.

## Quick start

```bash
python3 llm_agent_file_upload_intake_auditor.py examples/sample-hardened.json
python3 llm_agent_file_upload_intake_auditor.py examples/sample-exposed.json --format json
python3 llm_agent_file_upload_intake_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 llm_agent_file_upload_intake_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "llm_apps": [
    {"id": "support-doc-agent", "criticality": "critical",
     "malware_scan_before_parse": true, "extracted_text_injection_scan": false}
  ]
}
```

Each app declares the controls below as true/false (missing counts as
false). `criticality` is one of critical, high, medium, low and weights
that app in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `malware_scan_before_parse` | critical | 18 | No malware scan before parsing |
| `magic_byte_type_validation` | critical | 16 | File type trusted from extension or MIME header |
| `extracted_text_injection_scan` | critical | 16 | Extracted text reaches the model unscanned |
| `sandboxed_extraction` | high | 12 | Document extraction runs unsandboxed |
| `size_and_page_limits` | high | 10 | No upload size or page-count limits |
| `quarantine_on_suspicion` | high | 8 | Suspicious uploads are not quarantined |
| `metadata_stripping` | medium | 7 | Document metadata is passed through unstripped |
| `per_user_upload_rate_limit` | medium | 7 | No per-user upload rate limit |
| `intake_audit_logging` | medium | 6 | No audit log of intake decisions |

## Scoring

Per app: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`. A classroom/lab walkthrough
is in `docs/lab-guide.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, University Cyber Security Lecturer, AI Security
Engineer and AI Red Teamer, Director and Co-founder of Cyber Legends,
Lahore. More at https://cyberlegends.org

## License

MIT. See `LICENSE`.
