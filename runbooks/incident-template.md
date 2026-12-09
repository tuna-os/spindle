# Incident: <short title>

Copy this page to a new issue when an alert fires or a user reports an outage. Fill each part as facts become known. Write what you measured, not what you guess.

## Summary
- **Date and time (UTC)**: start, detection, end
- **Severity**: critical, warning or info
- **Component**: for example storage, federation, sync, metrics
- **Affected scope**: users, rooms or federated servers
- **Alert**: the alert name from the [runbook table](README.md), or "none"
- **Incident lead**:

## Impact
Who could not do what, and for how long. Give counts when you have them.

## Timeline
| Time (UTC) | Event |
|---|---|
| | Alert fired or report received |
| | First responder acknowledged |
| | Cause found |
| | Fix applied |
| | Service back to normal |

## Root cause
State the measured cause. Link the log lines, metrics or graphs that show it. If the cause is not known, write "not known" and list what you checked.

## Federation
- Servers that were affected or that sent bad traffic:
- Did the outbox queue grow? See [SpindleFederationBacklog](SpindleFederationBacklog.md).

## Resolution
The steps that restored service. Include the commands that you ran.

## Follow-up
| Action | Owner | Issue |
|---|---|---|
| | | |
