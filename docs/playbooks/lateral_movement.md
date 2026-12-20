# Lateral Movement

## Detection Criteria

An account accessing four or more distinct hosts within a 10-minute window (successful logins or network connections).

## Investigation Steps

1. Identify the account and the hosts accessed.
2. Review authentication logs across all accessed hosts.
3. Check whether the account was legitimate or compromised.
4. If suspicious, segment the network and review further.

## Response Actions

- Review authentication logs across all accessed hosts (P2).
- Consider network segmentation to limit further lateral movement (P3).

## Notes

Administrators often access multiple hosts. Verify the account's activity pattern before containment.
