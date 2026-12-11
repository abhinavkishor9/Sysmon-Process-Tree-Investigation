
# Troubleshooting Notes – Process Tree Investigation

## 1. Overview

This document records common issues that may occur while collecting and analysing Sysmon Process Creation events.

The purpose is to distinguish telemetry collection problems from genuine investigation findings.

All troubleshooting should preserve the existing endpoint security configuration.

## 2. Sysmon Service Not Found

### Symptom

The following command returns no service:

```powershell
Get-Service -Name "Sysmon*"
```

### Possible causes

- Sysmon is not installed.
- The service uses a different registered name.
- The installation is incomplete.
- The service is unavailable.

### Verification

```powershell
Get-Service |
    Where-Object {
        $_.Name -like "*Sysmon*"
    }
```

Also verify the executable:

```powershell
Test-Path "C:\Tools\Sysmon\Sysmon64.exe"
```

Do not assume the service is absent based only on one service-name query.

## 3. Sysmon Event Channel Unavailable

### Symptom

The following command fails:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational"
```

### Possible causes

- Sysmon is not installed correctly.
- The event channel is unavailable.
- The event provider or channel registration is missing.

### Verification

```powershell
Get-WinEvent -ListLog *Sysmon*
```

Record the exact error before making any configuration changes.

## 4. No Event ID 1 Records Returned

### Symptom

The event collection returns zero records.

### Possible causes

- No matching events occurred during the selected period.
- The collection start and end times are incorrect.
- Sysmon process creation logging is not configured.
- The event channel is disabled.
- The query is using an incorrect log name.

### Verification

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
} -MaxEvents 10
```

Check the channel status:

```powershell
Get-WinEvent -ListLog `
    "Microsoft-Windows-Sysmon/Operational" |
    Select-Object LogName, IsEnabled, RecordCount
```

A zero-event result does not prove that no process activity occurred.

## 5. Process Events Missing from the Test Window

### Symptom

The expected controlled process does not appear in the filtered event collection.

### Possible causes

- The event occurred outside the collection period.
- The process was launched before the start timestamp.
- The process creation event was not captured.
- The event query returned a different time range.

### Troubleshooting

Review the collection timestamps:

```powershell
$LabStartTime
$LabEndTime
```

Check the latest process creation events without the narrow time filter:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
} -MaxEvents 20 |
    Select-Object TimeCreated, RecordId, Message
```

Do not expand the collection period without recording the new time range.

## 6. Parent Process Not Found

### Symptom

`ParentFoundInCollection` is False in `process-tree.csv`.

### Explanation

This does not necessarily indicate a broken process relationship.

The parent may have been created before the collection started.

For example, the interactive PowerShell process may already have been running when the test began.

### Investigation

Compare:

- ParentProcessGuid.
- ParentImage.
- ParentProcessId.
- Process creation timestamps.
- Available events outside the initial collection window.

Record the relationship as not correlated within the collected dataset if the parent event is unavailable.

## 7. Missing Process GUID or Parent Process GUID

### Symptom

A parsed record contains an empty GUID field.

### Possible causes

- The event did not contain the expected field.
- XML parsing did not identify the field correctly.
- The event was incomplete.
- The source data differs from the expected Sysmon Event ID 1 structure.

### Verification

Inspect the original event:

```powershell
$Events[0].ToXml()
```

Check the XML EventData section before concluding that Sysmon failed to generate the field.

## 8. XML Parsing Issues

### Symptom

The event extraction script returns blank fields or errors.

### Possible causes

- The event XML structure differs from expectations.
- EventData fields are missing.
- The XML document was not imported correctly.
- The parser did not handle empty values.

### Verification

```powershell
$Events[0].ToXml()
```

Inspect the following XML structure:

```xml
<EventData>
    <Data Name="ProcessGuid">...</Data>
    <Data Name="ProcessId">...</Data>
    <Data Name="Image">...</Data>
    <Data Name="ParentProcessGuid">...</Data>
    <Data Name="ParentProcessId">...</Data>
    <Data Name="ParentImage">...</Data>
</EventData>
```

This is an illustrative structure. Actual values must come from the collected event.

## 9. Incorrect Process Tree Relationships

### Symptom

A parent-child relationship appears incorrect.

### Possible causes

- PID-based matching was used instead of GUID correlation.
- A parent event was missing.
- Multiple records were matched incorrectly.
- Process GUID values were not compared consistently.

### Recommended approach

Use:

```text
Child.ParentProcessGuid = Parent.ProcessGuid
```

Do not rely only on PID matching because Windows can reuse PIDs.

## 10. Suspicious Process Review Produces Flags

### Symptom

The review script identifies an encoded command, unusual path or unexpected parent-child relationship.

### Explanation

The review logic uses basic behavioural indicators.

A flagged event is not automatically malicious.

### Investigation

Examine:

- Full command line.
- Parent executable.
- Executable location.
- User context.
- Event timestamp.
- Supporting endpoint telemetry.

Record the reason for review and the evidence supporting the final assessment.

## 11. CSV Export Issues

### Symptom

CSV files are empty or contain unexpected columns.

### Verification

```powershell
Get-Item "$BasePath\analysis\process-events.csv" |
    Select-Object FullName, Length, LastWriteTime
```

Read the exported records:

```powershell
Import-Csv "$BasePath\analysis\process-events.csv" |
    Format-Table -AutoSize
```

An empty CSV may indicate that the source collection returned no records. It should not be treated as proof that the export command itself failed.

## 12. Evidence File Verification

Use:

```powershell
Get-ChildItem $BasePath -Recurse -File |
    Select-Object FullName, Length, LastWriteTime |
    Format-Table -AutoSize
```

Verify that:

- Expected files exist.
- File sizes are plausible.
- Original event evidence is preserved.
- Analysis outputs are separate from source evidence.
- Report findings are supported by the collected data.

## 13. Security Considerations

This lab uses read-only investigation commands and harmless process execution.

Do not disable Defender, alter Sysmon configuration or weaken endpoint protection settings to resolve a collection issue.

Investigate the cause first and preserve the existing security configuration.

## 14. Troubleshooting Summary

The most important troubleshooting principle is to distinguish missing telemetry from the absence of activity.

A failed query, incomplete collection window or unavailable parent event can affect process reconstruction.

Always validate the source event before interpreting an unexpected result as suspicious behaviour.
