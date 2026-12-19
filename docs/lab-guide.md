# Lab Guide: Auditing an LLM Agent Upload Intake

For cybersecurity and AI-security classes. All data is synthetic; no
live system, uploaded file or LLM API is touched.

1. Run the hardened sample and confirm 100/100, grade A, no findings.
2. Run the exposed sample. Which single missing control drops the
   critical app most, and why is unscanned extracted text a prompt
   injection path even when the file itself is clean?
3. Run the critical sample with `--fail-below 75` and check the exit
   code. Where would this gate sit in a CI pipeline?
4. Declare your own posture for a document-chat feature you design:
   list the nine controls honestly, run the auditor, then fix findings
   in report order and re-run until the verdict is SUPERVISED or better.
5. Discussion: which controls stop parser exploitation, which stop
   model-context attacks, and which only help after an incident?
