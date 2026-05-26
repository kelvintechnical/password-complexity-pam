# Lab: Implement Password Complexity (`pam_pwquality.so`)

- **Series:** linux-ops-mastery — RHCSA TCP Wrappers & PAM
- **Subjects covered:** **`pam_pwquality.so`**, **`/etc/security/pwquality.conf`**, **`password-auth`** / **`system-auth`** include chains, `authselect` profiles on RHEL 9, `pwscore` / `pam_pwquality` arguments (`retry`, `minlen`, `dcredit`, `ucredit`, `lcredit`, `ocredit`)
- **Career arcs covered:** RHCSA (password policy objectives), RHCE (image hardening), SRE (credential stuffing resistance), DevOps (CIS/STIG alignment), AI (policy-as-code)
- **Prerequisite:** Lab 72 — Explore PAM Config Files
- **Time Estimate:** 30 to 45 minutes
- **Difficulty arc:** Task 1 inventory · 2–3 read pwquality.conf · 4 trace pam stack · 5 simulate failure/success · 6 capstone + restore defaults

---

## Objective

See how RHEL enforces **password complexity** at the PAM layer: the **`pam_pwquality.so`** module consults **`/etc/security/pwquality.conf`** (and optional per-argument overrides on the pam.d line). You will trace where **`password-auth`** pulls `pam_pwquality` into **`password`** type stacks, and you will validate behavior by attempting a deliberately weak password in a **safe lab user** (never lock your only admin).

You will respect **`authselect`**: on modern systems, **`/etc/pam.d/password-auth`** may be generated. Prefer editing **`pwquality.conf`** and running **`authselect apply-changes`** where applicable, or work inside the **custom profile** workflow your org standardizes.

> **Lab safety note:** Create a disposable **`labuser1`** for password experiments. Do **not** weaken `root` password for demos. Task 6 removes the lab user and restores config backups.

---

## Concept: Password Changes Flow Through the `password` PAM Type

When `passwd` runs, PAM executes **`password`** lines — typically **`pam_pwquality.so`** (check complexity) then **`pam_unix.so`** (write shadow hashes).

```
passwd labuser1
   │
   ├─ password  pam_pwquality.so   ← consult pwquality.conf
   └─ password  pam_unix.so       ← write /etc/shadow if checks pass
```

> **Why this matters:** Editing **`pam_pwquality` arguments** without understanding **`pwquality.conf`** leads to duplicated/conflicting policy.

---

## 📜 Why pam_pwquality Exists — The Story

Historically, Linux relied on **`pam_cracklib`** and administrator-edited `pam.d` lines. Modern distributions standardized on **`libpwquality`**, exposing **`pam_pwquality.so`** with a **central config file** `/etc/security/pwquality.conf`. This split keeps **policy** (min length, character classes, dictionary checks) separate from **mechanism** (hashing algorithm in `pam_unix` / `authselect` crypto policy).

For RHCSA learners, the story is practical: **password quality is not `passwd` magic** — it is **PAM + config file**, auditable and repeatable.

> **The point of the story:** Compliance frameworks (PCI, CIS) ask *where* password rules live — you can point to **`pwquality.conf`** and the **`pam_pwquality`** line with confidence.

---

## 👪 The pwquality Family — Who Lives There

| Path | Role |
|---|---|
| `/etc/security/pwquality.conf` | Primary tunables |
| `/etc/pam.d/passwd` | User-facing password change stack |
| `/etc/pam.d/password-auth` | Shared include for many services |
| `pwscore` | CLI score preview (if installed) |

### Common tunables

| Setting | Meaning |
|---|---|
| `minlen` | Minimum password length score threshold |
| `dcredit` | Digit class requirements (negative = require) |
| `dictcheck` | Dictionary checks |

> **The point of the family tree:** **One file** (`pwquality.conf`) often governs many stacks via shared includes.

---

## 🔬 The Anatomy of a `pam_pwquality` Line — In One Diagram

```
password    requisite     pam_pwquality.so try_first_pass local_users_only retry=3
    │            │                    │                         │
    │            │                    │                         └─ module args
    │            │                    └─ shared object
    │            └─ fail-fast semantics (typical)
    └──────────────── PAM type: password phase
```

> **Reading rule:** Arguments are **space-separated tokens** after the `.so` path.

---

## 📚 pam_pwquality Reference Table

| Task | Command | Notes |
|---|---|---|
| Show config | `grep -vE '^#|^$' /etc/security/pwquality.conf` | Active lines only |
| Trace stack | `grep -n pam_pwquality /etc/pam.d/password-auth` | May be symlink |
| Authselect state | `authselect current` | Shows profile |
| Test scoring | `echo 'weak' | pwscore` | If package installed |
| Restore file | `cp -a BACKUP /etc/security/pwquality.conf` | Rollback |

> **Rule one of password policy:** **Test with a throwaway user.**

---

## 🎯 Career Pathway Sidebar

| Level | Why this lab matters |
|---|---|
| **RHCSA candidate** | Expect questions tying `pwquality.conf` ↔ `pam_pwquality` |
| **RHCE candidate** | Ansible `lineinfile` on `pwquality.conf` + validation |
| **SRE / Platform** | Ticket: "password change suddenly fails" → PAM logs |
| **DevOps** | Golden AMI must encode policy as data (`pwquality.conf`) |

---

## 🔧 The 6 Tasks

---

### Task 1 — Backup pwquality.conf and password-auth target

**Purpose:** Fast rollback.

```bash
sudo -i
TS=$(date +%F-%H%M%S)
cp -a /etc/security/pwquality.conf /root/pwquality.conf.$TS

REAL=$(readlink -f /etc/pam.d/password-auth)
cp -a "$REAL" /root/password-auth.real.$TS
echo "password-auth resolves to: $REAL"
```

**Human-Readable Breakdown:** Resolve symlink to real file before copying.

**Reading it left to right:** backup pwquality → `readlink -f` → backup resolved path.

**The story:** **authselect** means symlink chasing is mandatory.

**Expected output:**

```text
password-auth resolves to: /etc/authselect/password-auth
```

**Switches**

| Token | Meaning |
|---|---|
| `readlink -f` | Canonical path |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| Not a symlink | Backup `/etc/pam.d/password-auth` directly |

---

### Task 2 — Display active pwquality settings

**Purpose:** Baseline policy.

```bash
grep -vE '^#|^$' /etc/security/pwquality.conf | head -n 40
```

**Human-Readable Breakdown:** Strip comments/blanks for readability.

**Reading it left to right:** grep invert blank/comment lines.

**The story:** Know defaults before you change anything.

**Expected output:**

```text
minlen = 8
dcredit = 0
...
```

**Switches**

| Token | Meaning |
|---|---|
| `grep -vE` | Invert extended regex |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| Empty output | All defaults internal — add explicit lines in Task 3 |

---

### Task 3 — Tighten policy slightly for lab (minlen + digit requirement)

**Purpose:** Make weak passwords fail obviously.

```bash
cp -a /etc/security/pwquality.conf /etc/security/pwquality.conf.pre-lab

cat >> /etc/security/pwquality.conf <<'EOF'

# --- LAB: password-complexity-pam (remove after lab) ---
minlen = 12
dcredit = -1
EOF

grep -vE '^#|^$' /etc/security/pwquality.conf | tail -n 10
```

**Human-Readable Breakdown:** Append explicit overrides at file end (clearly marked).

**Reading it left to right:** safety copy → append → tail.

**The story:** **Append with banner** prevents merge conflicts mentally.

**Expected output:**

```text
minlen = 12
dcredit = -1
```

**Switches**

| Token | Meaning |
|---|---|
| `dcredit = -1` | Require at least one digit |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| `authselect` overwrites | Use `authselect enableprofile` custom workflow per site |

---

### Task 4 — Create `labuser1` and attempt a weak password change

**Purpose:** Observe PAM rejection messages.

```bash
useradd labuser1
echo 'labuser1:TempPass123!' | chpasswd

passwd labuser1 <<'EOF'
short
Shortshort
NoDigitsHere!!
EOF
```

**Human-Readable Breakdown:** Set initial known-good password, then feed bad passwords to `passwd` (may be interactive on some systems — in real class use `passwd labuser1` manually).

**Reading it left to right:** `useradd` → `chpasswd` → `passwd` attempts.

**The story:** **Failure text** is what you paste into tickets.

**Expected output:**

```text
BAD PASSWORD: The password is shorter than 12 characters
BAD PASSWORD: The password contains fewer than 1 digits
```

**Switches**

| Token | Meaning |
|---|---|
| `chpasswd` | Non-interactive password set (root only) |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| No error for weak pass | Confirm you appended to correct `pwquality.conf` |

---

### Task 5 — Set a compliant password and verify `/etc/shadow` round-trip

**Purpose:** Prove happy path still works.

```bash
echo 'labuser1:Correct-Horse-99-Staple' | chpasswd
grep '^labuser1:' /etc/shadow | cut -d: -f1-2
```

**Human-Readable Breakdown:** Strong password meets `minlen` + `dcredit`.

**Reading it left to right:** `chpasswd` → show hash fields.

**The story:** **Green path proof** closes the lab scientifically.

**Expected output:**

```text
labuser1:$y$...
```

**Switches**

| Token | Meaning |
|---|---|
| `cut -d: -f1-2` | Show user + hash only |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| `chpasswd` fails | Relax constraints slightly for classroom |

---

### Task 6 — Capstone + restore defaults

**Purpose:** Remove lab lines from `pwquality.conf`, delete lab user, restore pam backups if any file touched (none beyond pwquality here).

```bash
# Remove appended LAB block (simple approach: restore pre-lab copy)
mv -f /etc/security/pwquality.conf.pre-lab /etc/security/pwquality.conf

userdel -r labuser1 2>/dev/null || userdel labuser1

grep -n 'LAB: password-complexity-pam' /etc/security/pwquality.conf && echo "OOPS still present" || echo "OK: lab markers gone"
```

**Cleanup**

```bash
rm -f /root/pwquality.conf.* /root/password-auth.real.* 2>/dev/null
exit
```

**Human-Readable Breakdown:** `mv` restores vendor-ish file from pre-lab snapshot; remove user.

**Reading it left to right:** restore → userdel → verify marker absent.

**The story:** **Leaving pwquality.conf clean** avoids surprising the next student.

**Expected output:**

```text
OK: lab markers gone
```

**Switches**

| Token | Meaning |
|---|---|
| `userdel -r` | Remove home/mail spool if created |

**Troubleshoot**

| Symptom | Fix |
|---|---|
| Still see appended lines | Manually delete LAB section |

---

## 🔍 Password Policy Decision Guide

```
User cannot change password?
  │
  ├── Read journal for pam_pwquality errors
  │       └── journalctl -u sshd / login during attempt
  │
  ├── Confirm pwquality.conf active lines
  │       └── grep -v '^#' /etc/security/pwquality.conf
  │
  ├── Confirm pam_pwquality present in password stack
  │       └── grep pam_pwquality /etc/pam.d/passwd /etc/pam.d/password-auth
  │
  └── authselect profile drift?
          └── authselect check && authselect current
```

---

## ✅ Lab Checklist (6 Tasks)

- [ ] 01 Backup `pwquality.conf` + resolved `password-auth`
- [ ] 02 Show active pwquality lines
- [ ] 03 Append `minlen`/`dcredit` lab overrides
- [ ] 04 Create `labuser1` and observe weak password failures
- [ ] 05 Apply compliant password; inspect shadow hash
- [ ] 06 Restore `pwquality.conf`, remove user, delete backups

---

## ⚠️ Common Pitfalls

| Mistake | Symptom | Fix |
|---|---|---|
| Testing on root only | Lock self out | Use `labuser1` |
| Duplicating args on pam line and file | Confusion | Prefer central `pwquality.conf` |
| Ignoring authselect | Changes vanish | Learn profile workflow |
| Setting minlen absurdly high | Helpdesk flood | Match org policy |
| Leaving lab user | Orphan accounts | Task 6 `userdel` |

---

## 🎯 Career & Interview Strategy

**RHCSA candidate**
- Memorize pair: **`pam_pwquality.so`** + **`/etc/security/pwquality.conf`**.

**RHCE candidate**
- Molecule test: user + `expect` password change should fail then succeed.

**SRE / Platform interview**
- Mention **password history** (`remember`) as adjacent control in `pam_unix` / `pwhistory`.

**DevOps**
- Encode `pwquality.conf` in config management with checksum verification.

**AI / MLOps**
- Never auto-generate pam.d lines without validating against `authselect`.

---

## 🔗 Related Labs

| Lab | Connection |
|---|---|
| Lab 72 — Explore PAM Config Files | Stack reading |
| Lab 75 — pam_securetty | Different PAM type (`auth`) |
| Lab 77 — pam_listfile | Account deny lists |

---

## 👤 Author

**Kelvin R. Tobias**
[kelvinintech.com](https://kelvinintech.com) · [GitHub](https://github.com/kelvintechnical) · [LinkedIn](https://www.linkedin.com/in/kelvin-r-tobias-211949219)
