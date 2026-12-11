# Investigation Timeline – Process Tree Investigation
## Overview

This timeline documents the workflow followed during the Sysmon Process Tree Investigation.

The investigation focuses on controlled process execution, Sysmon Event ID 1 collection, parent-child process correlation and endpoint activity analysis.

Actual event timestamps and process identifiers should be populated from the collected evidence.

## Investigation Phases

| Phase | Activity | Purpose |
|---|---|---|
| 1 | Workspace preparation | Establish evidence and analysis directories |
| 2 | System information collection | Record host and operating system details |
| 3 | Sysmon verification | Confirm service and event channel availability |
| 4 | Controlled process execution | Generate known process activity |
| 5 | Event collection | Retrieve Sysmon Event ID 1 records |
| 6 | Event parsing | Extract process creation fields |
| 7 | Process tree reconstruction | Correlate parent and child processes |
| 8 | Execution context review | Examine paths, commands and users |
| 9 | Behavioural review | Identify patterns requiring investigation |
| 10 | Reporting | Document findings and limitations |

## Controlled Activity Sequence

The following is the planned test sequence, not a substitute for actual event timestamps.

| Activity | Process | Parent | Purpose |
|---|---|---|---|
| Test A | cmd.exe | PowerShell | Launch Command Prompt |
| Test A | whoami.exe | cmd.exe | Display current security identity |
| Test B | notepad.exe | PowerShell | Launch a harmless Windows application |

## Illustrative Process Relationships

### Test A

```text
pwsh.exe
    └── cmd.exe
          └── whoami.exe
```

### Test B

```text
pwsh.exe
    └── notepad.exe
```

These relationships must be validated using the actual `ProcessGuid` and `ParentProcessGuid` values.

## Correlation Notes

Process creation events should be correlated using:

```text
Child.ParentProcessGuid = Parent.ProcessGuid
```

A parent process may not appear in the collected timeline if it started before the collection window.

Such a relationship should be documented as not correlated within the available dataset.

## Investigation Findings

Complete after reviewing the actual evidence:

- Sysmon service and event channel availability.
- Number of Event ID 1 records collected.
- Controlled process activity observed.
- Parent-child relationships successfully reconstructed.
- Command-line observations.
- Any process records requiring additional investigation.
- Collection limitations.

## Timeline Conclusion

The timeline should describe the actual sequence of observed endpoint activity.

Do not insert assumed timestamps, process IDs or execution events.

The final timeline must be traceable to the collected Sysmon evidence.
