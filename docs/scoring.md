# Scoring

Each app earns the weight of every control it declares `true`; weights
sum to 100, so an app score is earned weight out of 100. The overall
score is the criticality-weighted average across apps (critical 4,
high 3, medium 2, low 1), so a public critical agent counts more than
an internal low-risk one.

| Score | Grade | Verdict |
|---:|---|---|
| 90-100 | A | HARDENED |
| 75-89 | B | SUPERVISED |
| 60-74 | C | EXPOSED |
| 40-59 | D | UNGUARDED |
| 0-39 | F | CRITICAL |

Findings are ranked critical first, then by weight, so the fix order in
the report is the order to work in. Gate a pipeline with
`--fail-below 75` (exit code 1 below the threshold).
