# Sysmon-Process-Tree-Investigation
## Overview
### 1. Introduction

Process tree investigation is an important part of endpoint detection and response.

It helps an analyst understand how applications and commands are launched on a Windows system and how different processes are connected.

When investigating suspicious endpoint activity, knowing that a process exists is not enough. The analyst also needs to understand which process started it, which user was involved and what command was executed.

This context helps distinguish normal application behaviour from activity that requires further investigation.

### 2. What Is a Process?

A process is a running instance of an application or program.

For example:

- Opening Notepad creates a Notepad process.
- Opening PowerShell creates a PowerShell process.
- Executing a command through Command Prompt may create another process.

Windows assigns each running process a Process ID (PID).

The PID helps identify a process instance, but Windows may reuse a PID after the original process exits.

### 3. What Is a Parent-Child Process Relationship?

When one process launches another, the launching process is called the parent and the newly created process is called the child.

For example:

```text
powershell.exe
    |
    └── cmd.exe
          |
          └── whoami.exe
```

In this example:

- PowerShell launches Command Prompt.
- Command Prompt launches whoami.exe.
- PowerShell is the parent of Command Prompt.
- Command Prompt is the parent of whoami.exe.

This relationship helps reconstruct how execution occurred.

### 4. What Is a Process Tree?

A process tree is a representation of parent-child process relationships.

It shows how processes are connected and helps analysts understand the execution chain.

For example, if an application launches PowerShell and PowerShell launches another executable, the process tree provides context about how that activity began.

A process tree is particularly useful when investigating:

- Unexpected script execution.
- Office applications launching command interpreters.
- Unusual application behaviour.
- Suspicious process chains.
- Possible execution through scripts or command interpreters.

An unusual process tree does not automatically prove malicious activity. The analyst must investigate the complete execution context.

### 5. Sysmon Event ID 1 – Process Creation

Sysmon is a Windows system monitoring utility that records selected system activity.

Event ID 1 records process creation information.

It provides fields that help identify the process, its parent, its command line and its associated user.

Important fields include:

| Field | Explanation |
|---|---|
| UtcTime | Process creation time |
| Image | Full executable path |
| CommandLine | Command used to start the process |
| ProcessId | Process identifier |
| ProcessGuid | Unique process identifier |
| ParentImage | Parent executable path |
| ParentProcessId | Parent process identifier |
| ParentProcessGuid | Parent process GUID |
| ParentCommandLine | Parent process command line |
| User | Associated user |
| Hashes | Available file hashes |
| IntegrityLevel | Process integrity level |

These fields provide the foundation for process tree reconstruction.

### 6. PID vs Process GUID

A PID is assigned to a running process by Windows.

However, PIDs can be reused after a process exits.

For example, one process may use PID 2500 and terminate. A later process may receive the same PID.

This can create ambiguity when analysing historical process events.

Sysmon also provides Process GUIDs.

A Process GUID is designed to uniquely identify a process instance within the available Sysmon telemetry.

The parent-child relationship can be established using:

```text
Child.ParentProcessGuid = Parent.ProcessGuid
```

This is more reliable than using PID values alone for historical correlation.

### 7. Why Command-Line Analysis Matters

The executable name tells us which program was started.

The command line tells us how it was started.

For example:

```text
powershell.exe -File C:\Scripts\maintenance.ps1
```

This indicates that PowerShell was instructed to execute a script.

Other arguments may control execution behaviour, specify input files or change how a process operates.

Some command-line patterns, such as encoded commands or hidden execution windows, may warrant additional examination.

However, such arguments can also have legitimate uses.

The analyst should investigate the complete command line and its surrounding context.

### 8. Understanding Parent Process Context

The parent process can provide useful clues about how execution began.

Examples:

| Parent process | Child process | Investigation context |
|---|---|---|
| explorer.exe | notepad.exe | User-launched application |
| powershell.exe | cmd.exe | Command interpreter launched by PowerShell |
| cmd.exe | whoami.exe | Identity command executed through CMD |
| WINWORD.EXE | powershell.exe | Office-launched script interpreter requiring review |

These are illustrative relationships. Their legitimacy depends on the environment and execution context.

### 9. Reconstructing a Process Tree

Process tree reconstruction involves matching the child process's ParentProcessGuid with the parent's ProcessGuid.

For example:

```text
Process A
    ProcessGuid: {AAAA}
    ParentProcessGuid: {ROOT}

Process B
    ProcessGuid: {BBBB}
    ParentProcessGuid: {AAAA}

Process C
    ProcessGuid: {CCCC}
    ParentProcessGuid: {BBBB}
```

The resulting process chain is:

```text
Process A
    └── Process B
          └── Process C
```

If the parent creation event is not available in the collection, the analyst may still have the parent's image name and PID from the child event.

The analyst should record that the parent could not be correlated within the collected dataset.

### 10. Identifying Behaviour Requiring Investigation

Certain process relationships and command-line patterns may require additional examination.

Examples include:

- Office applications launching script interpreters.
- Unexpected command interpreters.
- Executables running from unusual directories.
- Encoded or obfuscated command lines.
- Unexpected parent-child relationships.

These observations are indicators for investigation, not automatic proof of compromise.

A reliable assessment considers the process path, command line, user, parent process, timestamps and supporting telemetry.

### 11. Building an Investigation Timeline

A process tree explains the relationships between processes.

A timeline explains when the events occurred.

Combining both provides a better understanding of endpoint activity.

An analyst can use timestamps to determine the sequence of execution and correlate process events with other available telemetry.

This can help identify whether an activity was part of an expected workflow or requires further investigation.

### 12. Limitations of Process Creation Telemetry

Sysmon Event ID 1 provides valuable process creation information, but it does not independently explain everything that happened on an endpoint.

It does not by itself establish:

- Whether an executable is malicious.
- Whether a process successfully communicated with a remote server.
- Whether a file was modified.
- Whether registry persistence was created.
- Whether credentials were stolen.
- Whether an endpoint was compromised.

Additional telemetry may be needed, including file creation, network connections, registry changes, authentication events and endpoint protection alerts.

### 13. Key Takeaway

Process tree investigation is about understanding execution context.

An analyst should not judge a process only by its name. The parent process, command line, executable location, user identity, Process GUID and surrounding telemetry all contribute to the assessment.

The objective is to reconstruct what happened, establish what the evidence supports and identify what still needs investigation.

This lab focuses on practical endpoint investigation using Sysmon Process Creation telemetry.

The objective is to understand how Windows processes are created, how parent-child relationships are established, and how an SOC analyst can reconstruct process execution chains during an endpoint investigation.

The investigation uses Sysmon Event ID 1 to examine process creation events, command-line arguments, executable paths, user context, Process GUIDs, and parent process information.

Rather than treating an individual process as suspicious based only on its name, the lab follows an evidence-based approach to understand how and why the process was executed.

## Lab Objectives

### Purpose

The purpose of this lab is to develop practical skills in investigating Windows process execution and reconstructing parent-child process relationships using Sysmon telemetry.

The lab focuses on how an SOC analyst can use process creation events to understand endpoint activity and assess behaviour that may require further investigation.

### Technical Objectives

By completing this lab, the learner should be able to:

1. Prepare an organised workspace for endpoint investigation.
2. Verify Sysmon service availability and operational event logging.
3. Understand the structure and purpose of Sysmon Event ID 1.
4. Generate controlled process execution activity using harmless Windows applications and commands.
5. Collect process creation events from the Sysmon operational event channel.
6. Extract important process fields, including executable paths, command lines, timestamps and user information.
7. Differentiate between Process IDs and Process GUIDs.
8. Correlate processes using ProcessGuid and ParentProcessGuid.
9. Reconstruct parent-child execution relationships.
10. Examine process command lines and execution context.
11. Identify unusual process patterns that require additional validation.
12. Organise process activity chronologically using an investigation timeline.
13. Preserve source telemetry and maintain separate analysis outputs.
14. Prepare an investigation report based on observed evidence.

### Investigation Skills

The lab is also intended to strengthen the following SOC analyst skills:

- Endpoint telemetry analysis.
- Process execution investigation.
- Parent-child relationship analysis.
- Command-line investigation.
- Evidence correlation.
- Timeline reconstruction.
- Suspicious activity assessment.
- Investigation documentation.

### Expected Outcome

At the end of the exercise, the learner should be able to explain how a process tree is constructed, why parent-child relationships matter during endpoint investigation and how Sysmon Event ID 1 supports the analysis.

The learner should also be able to distinguish between a confirmed observation, a suspicious indicator and an activity that cannot be conclusively assessed using the available evidence.

### Assessment Criteria

The lab can be considered complete when:

- Sysmon availability has been verified.
- Relevant process creation telemetry has been collected.
- Process fields have been extracted successfully.
- Parent-child relationships have been examined.
- Command-line and execution context analysis has been performed.
- The investigation timeline has been prepared.
- Findings and limitations have been documented.

The final assessment must be supported by actual collected telemetry rather than illustrative process relationships or assumptions.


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

## Lab Scenario

### Scenario Background

A Windows workstation is under routine security monitoring. During endpoint activity review, the SOC team identifies PowerShell execution that requires examination.

PowerShell is a legitimate Windows administration and automation tool. However, it is also frequently used in attack techniques involving script execution, system discovery and other post-compromise activities.

The presence of PowerShell alone does not establish malicious activity.

The analyst must understand how the process was started, which user was involved, what commands were executed and whether additional processes were launched.

### Investigation Assignment

You are assigned to investigate process execution activity on the Windows workstation.

Your task is to use Sysmon telemetry to reconstruct the execution chain and establish whether the observed activity is consistent with the controlled test activity.

The investigation will use Sysmon Event ID 1 – Process Creation as its primary data source.

### Controlled Investigation Activity

To establish a known reference for the investigation, you will generate two harmless process execution chains.

#### Activity 1 – Command Execution

PowerShell launches Command Prompt, which executes the Windows identity command.

```text
pwsh.exe
    └── cmd.exe
          └── whoami.exe
```

The purpose is to understand how Sysmon records a process that launches another process, followed by a further child process.

#### Activity 2 – Application Launch

PowerShell launches Notepad.

```text
pwsh.exe
    └── notepad.exe
```

The purpose is to examine a straightforward application launch and identify its parent process.

These are controlled test activities, not examples of malicious execution.

### Analyst Responsibilities

As the investigating analyst, you must:

1. Verify that Sysmon is available and recording process creation events.
2. Generate the controlled process activity.
3. Collect relevant Event ID 1 records.
4. Examine process paths, command lines, users and timestamps.
5. Correlate parent-child relationships using Process GUIDs.
6. Identify whether the observed execution chains match the controlled activity.
7. Review any unrelated or unusual process activity captured during the collection window.
8. Document findings, evidence and investigation limitations.

### Investigation Questions

The investigation should answer the following:

- Which processes were created during the collection period?
- Which process launched Command Prompt?
- Which process launched Notepad?
- Was the `whoami.exe` execution associated with Command Prompt?
- Are the parent-child relationships supported by Process GUID correlation?
- Do the command lines match the controlled activity?
- Were any unrelated process events captured?
- Did any process require additional investigation?
- Is there enough evidence to reach a conclusion?

### Expected Investigation Approach

The analyst should not assume that a process is malicious because of its name, location or command-line arguments alone.

Each observation should be assessed using available context and supporting telemetry.

Where the parent process is not present in the collection window, the relationship should be documented as not fully correlated within the available dataset.

Where information is insufficient, the correct conclusion is that further investigation is required.

### Completion Criteria

The scenario is complete when the process creation evidence has been collected, parent-child relationships have been analysed, the execution timeline has been prepared and the findings have been documented.

The final report should clearly distinguish between controlled activity, other observed endpoint activity, suspicious indicators and conclusions supported by evidence.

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

