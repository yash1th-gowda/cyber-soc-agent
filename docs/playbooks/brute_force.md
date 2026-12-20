# Brute Force

## Detection Criteria

Five or more failed login attempts from the same source IP within a 10-minute window. Indicates automated password guessing.

## Investigation Steps

1. Identify the targeted accounts and the source IP.
2. Check whether any successful login followed the failures.
3. If a successful login is found, escalate to credential compromise playbook.
4. If no success, rate-limit or block the source IP at the perimeter.

## Response Actions

- Block or rate-limit source IP at the perimeter (P1).
- Review account lockout policy (P3).

## Notes

Legitimate users mistyping a password can trigger this rule. Verify before containment.
