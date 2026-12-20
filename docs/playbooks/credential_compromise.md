# Credential Compromise

## Detection Criteria

A successful login following three or more failed logins from the same source IP within a 10-minute window. This is a strong indicator of brute force or credential stuffing.

## Investigation Steps

1. Review the source IP reputation and geolocation.
2. Confirm with the account owner whether the successful login was authorized.
3. Check for subsequent privilege changes or credential dumping activity.
4. If compromise is confirmed, disable the account and revoke sessions.

## Response Actions

- Disable the affected account pending verification (P1).
- Force credential rotation (P2).
- Revoke active sessions (P1).
- Block the source IP at the perimeter if unauthorized (P1).

## Notes

This is a possible compromise, not a confirmed one. A legitimate user mistyping a password can also trigger this rule. Always verify with the account owner before containment.
