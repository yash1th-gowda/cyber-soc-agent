# Privilege Escalation

## Detection Criteria

Account added to a privileged group such as Administrators, Domain Admins, or Enterprise Admins.

## Investigation Steps

1. Identify the account, group, and host.
2. Confirm whether the change was authorized (change record, admin action).
3. Review recent privileged-group changes for the account.
4. If unauthorized, revert the membership and rotate credentials.

## Response Actions

- Review and, if unauthorized, revert the privileged group membership change (P1).
- Audit recent privileged-group changes (P2).

## Notes

Do not automatically disable the account; first confirm the change was unauthorized. Some recommendations are investigation-only and have no supported simulated response action.
