# Suspicious External Connection

## Detection Criteria

Outbound connection to a non-internal address, especially large transfers (>= 50 MB) or following PowerShell execution on the same host.

## Investigation Steps

1. Identify the destination IP/domain and the bytes transferred.
2. Check whether the connection follows PowerShell execution on the same host.
3. Review proxy or firewall logs for additional connections to the same destination.
4. If suspicious, block the destination IP/domain and isolate the host.

## Response Actions

- Block the destination IP/domain at the firewall (P1).
- Review outbound proxy logs for additional connections (P2).

## Notes

Legitimate software updates and cloud services use external connections. Verify before blocking.
