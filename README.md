
# Sysmon Process Tree Investigation

## Overview

This lab focuses on practical endpoint investigation using Sysmon Process Creation telemetry.

The objective is to understand how Windows processes are created, how parent-child relationships are established, and how an SOC analyst can reconstruct process execution chains during an endpoint investigation.

The investigation uses Sysmon Event ID 1 to examine process creation events, command-line arguments, executable paths, user context, Process GUIDs, and parent process information.

Rather than treating an individual process as suspicious based only on its name, the lab follows an evidence-based approach to understand how and why the process was executed.

## Lab Objectives

- Understand Windows process creation and parent-child relationships.
- Examine Sysmon Event ID 1 – Process Creation.
- Collect and analyse process creation telemetry.
- Understand the difference between Process IDs and Process GUIDs.
- Reconstruct process execution chains.
- Examine executable paths and command-line arguments.
- Identify process behaviour requiring further investigation.
- Build an investigation timeline.
- Document findings using supporting evidence.

## Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 Pro |
| Hostname | DESKTOP-9MMM37V |
| PowerShell | 7.7.0 |
| Sysmon Version | 15.21 |
| Sysmon Executable | C:\Tools\Sysmon\Sysmon64.exe |
| Event Channel | Microsoft-Windows-Sysmon/Operational |
| Primary Event | Event ID 1 – Process Creation |
| Monitoring Platform | Wazuh |
| Investigation Type | Read-only endpoint investigation |

## Investigation Scenario

An endpoint monitoring investigation requires examination of PowerShell activity on a Windows workstation.

The analyst needs to establish which process launched PowerShell, what commands were executed, whether additional processes were created, and whether the observed execution chain is consistent with expected activity.

To understand the telemetry, controlled and harmless process activity is used as a reference for the investigation.

The activity includes:

- Launching Command Prompt from PowerShell.
- Executing `whoami.exe` through Command Prompt.
- Launching Notepad from PowerShell.

The resulting Sysmon events are intended to demonstrate how process relationships can be reconstructed.

## Concepts Covered

### 1. Process Creation

A process is a running instance of an application or executable.

Windows assigns a Process ID (PID) to each process instance.

### 2. Parent-Child Relationships

When one process launches another, the launching process becomes the parent and the newly created process becomes its child.

For example:

```text
pwsh.exe
    |
    ├── cmd.exe
    |     |
    |     └── whoami.exe
    |
    └── notepad.exe
```

This is an illustrative execution chain representing the controlled test activity.

### 3. Sysmon Event ID 1

Sysmon Event ID 1 records process creation information.

Important fields include:

- UtcTime
- Image
- CommandLine
- ProcessId
- ProcessGuid
- ParentImage
- ParentProcessId
- ParentProcessGuid
- ParentCommandLine
- User
- Hashes

### 4. Process GUID Correlation

PIDs can be reused by Windows after a process exits.

Process GUIDs provide a more reliable way to correlate process creation events.

The relationship between `ProcessGuid` and `ParentProcessGuid` helps reconstruct parent-child execution chains.

### 5. Behavioural Investigation

An unusual parent-child relationship or command line may require further examination.

However, an unusual process relationship does not automatically establish malicious activity.

The analyst must consider execution context, executable location, user identity, command-line arguments and supporting telemetry.

## Investigation Workflow

1. Create the investigation workspace.
2. Capture system information.
3. Verify Sysmon service and event logging.
4. Generate controlled process activity.
5. Collect Sysmon Event ID 1 records.
6. Extract process creation fields.
7. Reconstruct parent-child relationships.
8. Analyse command lines and execution context.
9. Review potentially suspicious process patterns.
10. Build an investigation timeline.
11. Document findings and limitations.

## Evidence and Analysis

The investigation workspace is organised into four directories:

```text
Step02-Lab01/
│
├── evidence/
├── logs/
├── analysis/
└── reports/
```

Planned evidence and analysis outputs include:

| File | Purpose |
|---|---|
| system-information.txt | Host and operating system details |
| sysmon-status.txt | Sysmon service and event channel status |
| controlled-activity.txt | Record of controlled test activity |
| process-creation-events.xml | Structured Sysmon event export |
| process-events.csv | Parsed process creation events |
| process-inventory.csv | Process execution inventory |
| process-tree.csv | Parent-child process relationships |
| suspicious-process-review.csv | Records requiring manual review |
| investigation-timeline.csv | Chronological process activity |
| investigation-report.md | Final investigation report |

Only successfully generated and verified files should be included in the final evidence inventory.

## Key Learning Outcomes

This lab demonstrates how an SOC analyst can:

- Investigate process execution rather than relying only on process names.
- Understand parent-child process relationships.
- Use Sysmon telemetry to reconstruct execution chains.
- Correlate processes using Process GUIDs.
- Examine command-line arguments and user context.
- Identify behaviour requiring additional investigation.
- Maintain an evidence-based investigation record.

## Investigation Limitations

This lab primarily uses Sysmon Event ID 1.

Process creation telemetry alone cannot establish whether a file is malicious, whether credentials were compromised, or whether a workstation was successfully compromised.

Additional evidence such as network connections, file creation, registry modifications, authentication logs and endpoint protection alerts may be required.

A process flagged by a heuristic should be treated as requiring review, not automatically classified as malicious.

## Conclusion

Process tree investigation is an important endpoint investigation skill.

Understanding which process launched another process provides valuable context during security alert triage and incident investigation.

The key takeaway is that process execution must be analysed in context. Parent-child relationships, command lines, executable paths, user information and supporting telemetry should be considered together before reaching an investigation conclusion.
