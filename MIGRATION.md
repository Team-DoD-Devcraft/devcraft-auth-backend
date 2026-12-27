# Legacy Mentor migration runbook

The legacy migration must be rehearsed against an isolated MongoDB fixture with file-backed or mocked mail delivery. Run the dry run first, review the status breakdown, then run the apply mode with `FRONTEND_ORIGIN` set to the deployed frontend origin. Approved legacy applications receive one replacement, single-use invitation; existing account identities and role grants are not recreated or removed. A failed mail delivery leaves the invitation in `delivery_failed` so an administrator can use the normal resend endpoint.

Rollout order:

1. Deploy Central Auth with the invitation validation/completion endpoints and the legacy recovery page available.
2. Run `npm run mentors:migrate` without `--apply` and review the output.
3. Run `npm run mentors:migrate -- --apply` once, using the cloud auth database and approved mail transport.
4. Verify a migrated account through POST invitation validation and signed-in linking, and verify resend after a simulated delivery failure.
5. Switch the frontend to the invitation flow.

Rollback compatibility:

- Do not delete migrated applications or invitations during rollback.
- Keep the new invitation endpoints and resend endpoint available while an older frontend is restored; the old OTP consumer cannot complete replacement invitations.
- If rollback requires the old frontend, provide the recovery page or keep Central Auth deployed until all outstanding replacement invitations are redeemed or reissued.
- Re-running the migration is idempotent for migrated applications, active invitations, and used invitations.
