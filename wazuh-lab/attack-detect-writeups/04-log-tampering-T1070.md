# Log Tampering / Anti-Forensics (T1070.002, T1070.003)

## Objective

Continue the attacker story from writeup #3: having created a backdoor
account and escalated it to sudo, a real attacker's next move is covering
their tracks. Test whether Wazuh detects two common anti-forensics
actions — clearing the SSH auth log and clearing shell history — and
close each resulting gap with a custom rule.

This is the **Defense Evasion** MITRE tactic — the first of the four
writeups to cover it. Writeups #1–#3 covered Credential Access, Discovery,
and Persistence/Privilege Escalation.

## Lab setup and scope

- **Attacker:** shell access on the VM, continuing from the writeup #3 compromise
- **Target:** Ubuntu 22.04 VM `labvm`, `192.168.56.101`, Wazuh agent v4.14.8
- **SIEM:** Wazuh manager/indexer/dashboard v4.14.8 on the Parrot host
- **FIM config change:** `/var/log` added to the agent's `<syscheck>`
  directories with `realtime="yes"`, and the default
  `<ignore type="sregex">.log$|.swp$</ignore>` rule narrowed to just
  `.swp$`. By default, Wazuh's FIM ignores every `.log` file globally —
  `auth.log` was invisible to FIM until this was changed.
- **Second FIM config change (added after the initial history-clearing
  test showed zero detection):** `/home/cisco` added to the same
  realtime `<syscheck>` directories, since `/home` isn't in Wazuh's
  default FIM scope either (only `/etc`, `/usr/bin`, `/usr/sbin`, `/bin`,
  `/sbin`, `/boot` are watched out of the box). This is what makes
  `~/.bash_history` visible to FIM at all.

## Attack steps

```bash
# 1. Empty the auth log without deleting it (deleting is noisier - FIM
#    flags "file deleted" immediately, which a careful attacker avoids)
sudo bash -c '> /var/log/auth.log'

# 2. Clear shell history: -c drops it from memory, -w forces it to disk
#    immediately (otherwise it's only cleared when the shell session ends)
history -c && history -w
```

## Telemetry observed

**Action 1 (`auth.log` truncate) — partially detected, with a twist.**
The FIM alert didn't show a drop to 0 bytes — it showed the file **growing**
(e.g. `81` → `273` bytes). Reason: syscheck compares against its last
recorded baseline, not the literal instant of truncation, and `sudo` itself
writes to `auth.log` when a command finishes. The raw content after
truncation contained an **orphaned** log line:

```
Nov 16 16:27:00 labvm sudo: pam_unix(sudo:session): session closed for user root
```

with no matching `session opened` / `COMMAND=` line before it — normally
sudo logs all three. The explanation: `sudo` logs "session opened" and
"COMMAND=" *before* running the wrapped command; our wrapped command *was*
the truncate, so those two lines were destroyed by the very truncation
they preceded. The "session closed" line is written *after* the command
finishes, when the file was already empty, so it alone survived.

**Finding:** the attacker's own truncate command mostly erased the record
of itself, but left a structural anomaly — an orphaned `session closed`
with no `session opened` — that a human analyst could spot by eye, even
without any alert firing.

**Action 2 (`history -c && history -w`) — initially zero detection, then closed.**
A targeted search (`full_log:*history*`) across the full event stream
returned no results at all on the first pass. The reason: `~/.bash_history`
isn't in Wazuh's default FIM scope (only `/etc`, `/usr/bin`, `/usr/sbin`,
`/bin`, `/sbin`, `/boot` are watched by default — not `/home`). I added
`/home/cisco` to the agent's realtime `<syscheck>` directories and wrote
a second custom rule, 100102, reusing the exact pattern that worked for
rule 100101 (chain off 550, match the file by regex, check
`changed_fields` for `size`). Re-running the same attack command fired it
cleanly: size dropped from `2010` to `0` bytes (alert id
`1796125602.298036`) — a literal, true drop to zero, not an
approximation. Unlike `auth.log`, nothing else writes to `.bash_history`
on its own, so there's no "self-logging floor" here — this is cleaner
evidence than 100101's.

## Detection

| Action | Rule | Level | Result |
|---|---|---|---|
| `auth.log` truncate (`1502` → `81` bytes) | 550 (generic FIM) + custom **100101** | 7 / 12 | **Detected, live-confirmed.** |
| Follow-up self-logging growth (`81` → `386` bytes) | 550 + custom **100101** | 7 / 12 | Also fired — see limitation below. |
| `history -c && history -w` (`2010` → `0` bytes) | 550 (generic FIM) + custom **100102** | 7 / 12 | **Detected, live-confirmed.** |

## Triage verdict

**Both tested anti-forensics actions are now detected, each via a
purpose-built custom rule.** `auth.log` tampering is caught the moment
the file's size changes (rule 100101). Shell history clearing is caught
the moment `history -w` forces the cleared history back to disk (rule
100102) — closing what was originally a confirmed blind spot, by
extending FIM to a directory Wazuh doesn't watch by default and reusing
the same `changed_fields`-based rule design across both files.

One precise, honest limitation remains, worth stating rather than
glossing over: rule 100102 fires on the disk **write** (`history -w`),
not on `history -c` run alone with no `-w`. A bare `history -c` genuinely
leaves nothing for any file-based tool to see, since it only touches the
shell's in-memory state. In practice this is a narrow edge case — it
only outlives the current shell session, and the realistic, persistent
version of this attack (the one actually tested here) is the one that
gets caught. Closing that last sliver fully would require command-level
execution auditing (`auditd`), which this VM still does not have
installed — that remains a deliberate scope boundary of this writeup,
not an oversight.

## Response recommendation

- Install and enable `auditd` with an execve-watching rule set to close
  the one remaining sliver this writeup's FIM-based rules can't reach —
  a bare `history -c` with no `-w`. This is a smaller, more targeted
  recommendation than before, now that the realistic persistent version
  of history clearing is already covered by rule 100102.
- Forward logs to a remote/centralized syslog collector in near-real-time.
  If `auth.log` is shipped off-host the instant it's written, a local
  truncate can't erase what's already left the machine — this defeats the
  entire class of attack, not just this one technique.
- Consider `chattr +a` on `auth.log` (append-only) so even root can't
  truncate it without first removing the attribute — raises the bar for
  a local attacker.
- Treat an orphaned PAM `session closed` (no matching `session opened`)
  as a manual red flag worth a saved search, even without a dedicated rule.

## Detection engineering: closing the gap

Rule 550 doesn't say *which* attribute changed — size, permissions,
ownership, hash, all look the same to it. For a log file like `auth.log`,
a size change specifically is the meaningful signal (a healthy,
actively-written `auth.log` should only ever grow), so I wrote a rule
that chains off 550 and narrows to exactly that:

[`detection-rules/100101-auth-log-size-drop.xml`](../detection-rules/100101-auth-log-size-drop.xml)

```xml
<rule id="100101" level="12">
  <if_sid>550</if_sid>
  <field name="file">^/var/log/auth\.log$</field>
  <field name="changed_fields">size</field>
  <description>auth.log size changed - investigate possible log tampering</description>
  <mitre>
    <id>T1070.002</id>
  </mitre>
  <group>local,syslog,sshd,log_tampering,defense_evasion,</group>
</rule>
```

**How it works:** rather than approximating a numeric "before < after"
comparison with digit-count regexes (my first attempt — it needed
hand-tuned thresholds and kept missing due to the self-logging floor
described above), this version checks Wazuh's own `changed_fields`
attribute list for `size` directly. If syscheck reports size as one of
the attributes that changed on `auth.log`, the rule fires — no threshold
guessing needed.

**Confirmed status:** deployed on the manager and verified live against a
real test — a controlled truncation dropped the file from `1502` to `81`
bytes, and rule 100101 fired on that event. A follow-up routine write
(the self-logging behavior from the orphaned-PAM-line finding above)
grew the file from `81` to `386` bytes, and the rule fired on that too.

**Known limitation, found during this same test:** because the rule
checks *that* size changed rather than the direction, it fires on growth
as well as shrinkage — the `81 → 386` growth event is proof of that. In
practice this means 100101 is a "go investigate `auth.log`" signal, not
standalone proof of tampering on its own; correlating it with surrounding
PAM/sudo events (as this writeup already does) is what turns an alert
into an actual verdict. A future refinement would be to also check
`size_before`/`size_after` for a genuine decrease, now that the exact
field names (`file`, not `path`; `changed_fields`, not
`changed_attributes`) are confirmed against a real fired alert.

**The same pattern, applied to the second gap.** Once rule 100101's
design was confirmed working, closing the `history -c && history -w`
blind spot was a direct reuse of it — extend FIM to the directory that
contains the target file, then chain a rule off 550 checking
`changed_fields` for `size`:

[`detection-rules/100102-bash-history-tamper.xml`](../detection-rules/100102-bash-history-tamper.xml)

```xml
<rule id="100102" level="12">
  <if_sid>550</if_sid>
  <field name="file">\.bash_history$</field>
  <field name="changed_fields">size</field>
  <description>.bash_history modified - possible history clearing/tampering</description>
  <mitre>
    <id>T1070.003</id>
  </mitre>
  <group>local,syslog,sshd,log_tampering,defense_evasion,</group>
</rule>
```

**Confirmed status:** deployed on the manager and verified live. Running
`history -c && history -w` against `/home/cisco/.bash_history` dropped
its size from `2010` to `0` bytes, and rule 100102 fired on that event
(alert id `1796125602.298036`, level 12, MITRE `T1070.003` / Clear
Command History). Because nothing else writes to `.bash_history` the
way `sudo` self-logs to `auth.log`, this alert shows the real, literal
size drop — no self-logging floor to account for here.

## Evidence

![Custom rule 100101 confirmed firing](../screenshots/04-rule-100101-confirmed.png)
*Rule 100101 live-fired on a real `auth.log` size change — level 12, correct MITRE tag (`T1070.002` / Defense Evasion), `firedtimes: 5` — confirming the custom rule works end-to-end, not just that it loaded without error.*

![auth.log FIM alert showing a size change](../screenshots/04-auth-log-fim-change.png)
*Rule 550 firing on `/var/log/auth.log` after FIM was extended to `/var/log` — proof the file is now actually monitored, which it was not by default.*

![No results for a history-clearing search (before the fix)](../screenshots/04-history-clear-no-results.png)
*`full_log:*history*` returning zero hits across the full event stream — the detection gap this writeup originally found, before `/home` was added to FIM and rule 100102 was written.*

[`04-rule-100102-alert.json`](../screenshots/04-rule-100102-alert.json)
*Full alert JSON for rule 100102 firing on the retest: `syscheck.path` = `/home/cisco/.bash_history`, `size_before: "2010"`, `size_after: "0"`, `rule.id: "100102"`, `rule.level: 12`, MITRE `T1070.003` / Clear Command History — the gap closed.*

## Tuning/hardening notes

- Removing `.log$` from the global FIM ignore pattern creates real
  trade-offs: every `.log` file under `/var/log` is now watched, not just
  `auth.log`, which noticeably increases FIM alert volume from routine
  system activity (cron, systemd). In production this would need scoping
  to specific files, not a whole directory.
- Same MITRE lesson as writeup #3: rule 550's default tag (`T1565.001`,
  "Stored Data Manipulation", Impact tactic) is generic and doesn't
  reflect the actual attacker intent here (Defense Evasion /
  `T1070.002`). The custom rule 100101 carries the more accurate tag.
- Extending FIM to `/home/cisco` to watch `.bash_history` has the same
  noise trade-off as extending it to `/var/log`: every file-size change
  anywhere under that directory is now visible to syscheck, not just the
  one file this writeup cares about. In production this would be scoped
  to the specific file, not the whole home directory.
- Rule 100101 trades precision for simplicity: it alerts on any size
  change to `auth.log`, not just drops. Tightening it to fire only on a
  genuine decrease (using the now-confirmed field names) would cut noise
  further, at the cost of more rule complexity.
