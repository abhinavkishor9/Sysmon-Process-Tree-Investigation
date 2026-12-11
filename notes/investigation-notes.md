
# Investigation Notes – Process Tree Investigation

## 1. Investigation Overview

This investigation focuses on Windows process execution and parent-child relationships using Sysmon Event ID 1.

The objective is to understand how processes are launched, collect process creation telemetry, reconstruct execution chains and examine whether observed activity requires further investigation.

The investigation follows a read-only approach. No Defender or Sysmon protection settings are intentionally modified.

## 2. Investigation Environment

| Component | Details |
|---|---|
| Hostname | DESKTOP-9MMM37V |
| Operating System | Windows 11 Pro |
| PowerShell | 7.7.0 |
| Sysmon | 15.21 |
| Event Source | Microsoft-Windows-Sysmon/Operational |
| Primary Event | Event ID 1 |
| Monitoring Platform | Wazuh |

## 3. Data Source

### Sysmon Event ID 1 – Process Creation

Event ID 1 provides process execution information.

The following fields are relevant:

| Field | Investigation purpose |
|---|---|
| UtcTime | Process creation timestamp |
| Image | Executable path |
| CommandLine | Process execution command |
| ProcessId | Process identifier |
| ProcessGuid | Unique process identifier |
| ParentImage | Parent executable |
| ParentProcessId | Parent process identifier |
| ParentProcessGuid | Parent process GUID |
| ParentCommandLine | Parent execution command |
| User | Associated user |
| Hashes | Available file hashes |
| IntegrityLevel | Process integrity context |

## 4. Controlled Test Activity

The lab uses harmless process execution to establish known activity for comparison with Sysmon telemetry.

### Test A – Command Prompt Execution

```text
pwsh.exe
    |
    └── cmd.exe
          |
          └── whoami.exe
```

Activity:

- PowerShell launches Command Prompt.
- Command Prompt executes `whoami.exe`.
- The command displays the current security identity.

### Test B – Notepad Execution

```text
pwsh.exe
    |
    └── notepad.exe
```

Activity:

- PowerShell launches Notepad.
- Notepad remains available for inspection until event collection is completed.

These are intended controlled execution chains. Actual process relationships must be validated against collected Sysmon events.

## 5. Process Creation Analysis

The collected Event ID 1 records are examined for:

- Process executable.
- Parent executable.
- Process ID.
- Parent Process ID.
- Process GUID.
- Parent Process GUID.
- Command-line arguments.
- User identity.
- Execution timestamp.
- Available file hashes.

### PID and GUID Correlation

A PID identifies a process instance while it is running, but Windows can reuse PIDs.

Process GUIDs are more suitable for correlating process creation events.

The relationship is:

```text
Child.ParentProcessGuid = Parent.ProcessGuid
```

This relationship helps establish the parent-child execution chain when the relevant parent creation event is available.

A missing parent event in the collection does not necessarily indicate an invalid relationship. The parent may have started before the collection window.

## 6. Process Tree Reconstruction

The process tree is reconstructed by matching each process's `ParentProcessGuid` against the `ProcessGuid` of another collected process.

The analysis should identify:

1. Processes whose parent is present in the collected dataset.
2. Processes whose parent is outside the collection window.
3. Process relationships matching the controlled test activity.
4. Unexpected process relationships requiring review.

### Observed Process Tree

Complete this section using the actual collected `process-tree.csv`.

Do not insert illustrative relationships as confirmed findings.

## 7. Command-Line and Execution Context Analysis

The following questions guide the investigation:

- Does the executable run from its expected location?
- Does the command line match the observed activity?
- Is the parent process consistent with the execution chain?
- Is the associated user expected?
- Are command-line arguments unusual?
- Are hashes available for further validation?

A command-line argument such as `-EncodedCommand` may warrant investigation, but it is not sufficient on its own to establish malicious execution.

## 8. Suspicious Behaviour Review

Potential review indicators include:

| Indicator | Investigation reason |
|---|---|
| Office application launches PowerShell | Could indicate document-driven script execution |
| Unexpected script interpreter | May require examination of the initiating process |
| Executable in an unusual directory | Requires file and path validation |
| Encoded or obfuscated arguments | May conceal execution intent |
| Unexpected parent-child relationship | Requires execution-context analysis |

These indicators are investigation heuristics, not standalone detection verdicts.

### Actual Review Findings

Populate this section from `suspicious-process-review.csv`.

For each flagged record, document:

- Process name.
- Parent process.
- Command line.
- Executable path.
- User.
- Reason for review.
- Supporting or contradicting evidence.
- Final assessment.

## 9. Investigation Timeline

Use `investigation-timeline.csv` to establish the sequence of observed process creation events.

The timeline should distinguish:

- Controlled test activity.
- Other endpoint activity captured during the collection window.
- Events that could not be correlated to a parent within the collected dataset.

## 10. Evidence Handling

The investigation uses the following evidence structure:

```text
evidence/
logs/
analysis/
reports/
```

Original event evidence should be preserved separately from parsed CSV files.

Parsed files are useful for analysis but should not replace the original event records.

Record collection timestamps and retain the original event identifiers where available.

## 11. Findings and Assessment

Complete this section after validating the actual output.

| Investigation area | Result |
|---|---|
| Sysmon availability | To be completed from verification output |
| Event ID 1 availability | To be completed from collection output |
| Controlled process activity | To be validated |
| Parent-child correlation | To be completed |
| Command-line review | To be completed |
| Suspicious pattern review | To be completed |
| Timeline analysis | To be completed |

### Evidence-Based Assessment

Classify findings as:

- **Confirmed:** Directly supported by collected evidence.
- **Suspicious:** An observation that warrants further examination.
- **Unknown:** Insufficient information to reach a conclusion.

Do not classify an endpoint as compromised based only on process names or heuristic flags.

## 12. Limitations

- The investigation primarily covers Sysmon Event ID 1.
- The collected time window may exclude earlier parent processes.
- Sysmon configuration determines which events are captured.
- Process creation does not independently establish malicious intent.
- Network, file, registry and authentication activity require additional telemetry.

## 13. Conclusion

The purpose of this investigation is to understand how process creation telemetry can support endpoint investigation.

The final conclusion should be based on the actual collected events, reconstructed process relationships and supporting evidence.

Document whether the controlled execution chains were observed as expected and whether any unrelated activity required additional investigation.
