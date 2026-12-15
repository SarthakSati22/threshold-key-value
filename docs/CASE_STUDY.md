# Case study: leak-proof question papers

**Problem.** A university encrypts its end-semester papers, but whoever holds the one
decryption key, or the system that stores it, can leak every paper. A leak means
re-exams for thousands of students.

**Design.** The paper key K is split 3-of-5 among the Controller of Examinations,
Dean Academics, HOD, Registrar and an External Examiner.

| Scenario (run `case_study/exam_paper_vault.py`) | Outcome |
|---|---|
| Setup: papers encrypted with AES-256-GCM, K split and sent in signed, encrypted envelopes | each official's share passes the Feldman check; vault sealed |
| Two officials try to open the papers the night before | blocked: needs 3 valid shares |
| A dishonest official submits a modified share | rejected by Feldman and logged with the reason |
| Three officials on exam morning | K rebuilt, checked against C₀, paper decrypted, K wiped |
| An attacker replays a recorded envelope later | rejected: stale session ID |
| Someone edits the audit log | detected: hash chain breaks |

**Why it is better than today's practice.** One password-protected file or one
custodian is a single point of failure. Plain Shamir (as in HashiCorp Vault)
would split the key but could not detect a bad share or say who submitted it.
