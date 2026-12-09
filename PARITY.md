# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `2/2` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_clean_bidirectional_sync` | PASS | 29 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | PASS | 11 | actions=["conflict:budget.xlsx"] |
