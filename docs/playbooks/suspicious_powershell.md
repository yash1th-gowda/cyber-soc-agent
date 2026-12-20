# Suspicious PowerShell Execution

## Detection Criteria

PowerShell process creation containing obfuscation or download indicators such as `-enc`, `-nop`, `iex`, `Invoke-WebRequest`, or download strings.

## Investigation Steps

1. Identify the user, host, and command line.
2. Check whether the command downloads and executes code from a remote source.
3. Review endpoint telemetry for the host around the event time.
4. If malicious, isolate the host and preserve forensic evidence.

## Response Actions

- Isolate the affected host from the network (P1).
- Preserve forensic evidence (memory + disk) before remediation (P1).
- Rotate credentials for accounts with sessions on the host (P1).

## Notes

Administrators may use PowerShell for legitimate maintenance. Verify before isolation.
