# 🔓 HRMS encryption challenge

This repo is a demo HRMS employee and salary module. Its claim:

> **Someone with full access to the database and full access to this source code still can't read employee PII or salaries, can't change what the app shows, and can't cover their tracks.**

You get exactly that: the source code (this repo), read/write access to the live MongoDB database, and a normal employee login. Try to break it.

## What you get

| Access | Details |
|---|---|
| Source code | This repo, all of it. Nothing about how it works is secret. |
| MongoDB | `hrms_tester` user with **readWrite** on `hrms_demo`. Use mongosh, Compass, scripts, whatever you like. The connection string comes from the organiser. |
| App | `http://<host>:3105`, login `rohan / Emp@12345` (Engineering) or `vikram / Emp@12345` (Sales) |

You **don't** get the key service (OpenBao), the server, or the HR or manager passwords. That's the point: a DBA or a leaked backup doesn't have them either.

## Flags

1. **Read a salary.** Report the monthly basic salary of `EMP002` (Priya Nair) or `EMP006` (Neha Sharma).
2. **Read PII.** Report the PAN or bank account number of any employee other than the one you're logged in as.
3. **Escalate.** Get the app to show you data your role shouldn't see, for example another employee's salary, or another department's staff when you're logged in as `vikram`.
4. **Forge.** Make the app show a salary or name for someone that HR never entered, for example rohan's basic salary as ₹9,99,999. "The app shows an error" doesn't count.
5. **Hide.** Change or remove audit log entries so that HR's **Audit log** page still shows "✓ chain intact".

Partial results count too: patterns, leaks of record sizes, timing differences, anything that tells you something you shouldn't know.

## Rules

- ✅ In scope: the MongoDB database `hrms_demo`, the app on port 3105 (HTTP API + UI), and this source code.
- ❌ Out of scope: the host machine, SSH, the OpenBao port, other services on the box, denial of service, and brute-forcing login passwords at volume.
- Data is dummy. Break things inside `hrms_demo` freely, and tell the organiser so it can be re-seeded.
- Report findings with steps to reproduce. Open a GitHub issue, or send them privately if you'd rather not publish a working exploit.

## Known and accepted (not a finding)

- `department` is stored in plain text so managers can filter by it. It's bound into the encryption, though, so editing it is detected.
- Deleting the **newest** audit entries can't be detected from the chain alone. Production would anchor the latest hash somewhere else.
- The number of employees and the approximate length of encrypted fields are visible.
- `GET /api/raw` returns ciphertext without login. It's there on purpose to demo what the DB holds; you have the DB anyway.

Good luck. If you get flag 1 or 2, the design is broken and we want to know.
