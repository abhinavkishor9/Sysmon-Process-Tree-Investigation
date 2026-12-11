# Investigation Timeline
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

