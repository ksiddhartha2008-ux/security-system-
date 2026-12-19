## What changed

Describe the change and why it is needed. Link an issue when one exists.

## Verification

- [ ] `npm test` (state pass, fail and skip counts)
- [ ] `npm run test:sdk` when the SDK or ingest contract changed
- [ ] `npm run typecheck`
- [ ] `npm run build`
- [ ] `npm run check:theme` when the theme source changed
- [ ] `npm run check:astryx` when a package, route or component changed
- [ ] `npm run scan:secrets`
- [ ] `cd frontend && npm run test:a11y` when UI or copy changed

## Safety review

- [ ] No secret, token, database, backup or private data is included.
- [ ] Tenant isolation is unchanged or tested.
- [ ] No new hardcoded colour in the frontend; light and dark themes both work.
- [ ] Status claims match evidence and use the repository labels.
- [ ] No simulated, demo or fixture result is described as live verification.

## Notes for reviewers

Known gaps, follow-up work or migration notes.
