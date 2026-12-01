# AUTO SHOP PRO — project boundary and scale-readiness audit

Status: preparation only; no production schema or data changed.
Branch: scale-readiness-audit-20261202

## Ownership boundary
AUTO SHOP PRO owns its shop tenancy and commerce data in its dedicated Supabase project: shops, shop settings, products, customers, orders, order items, promotions, riders, expenses, service payments, licenses, login attempts, credentials and delivery quotes. Exact table ownership must be reconciled with the live catalog and every server query before any migration.

JARVIS is an external orchestrator. Its integration is a scoped, authenticated read-only summary contract; it must not directly access shop credentials, login attempts, customer details, payment records or mutate orders.

SAFE-ELEC and AUTO IoT PRO have no ownership over AUTO SHOP tables and must not share credentials or tenant identifiers.

## Evidence observed
- AUTO SHOP PRO uses a separate Supabase project (project ref: `xbaxkjdqvwligbbsltvb`).
- Inspected public tables include `shops`, `shop_settings`, `shop_products`, `shop_customers`, `shop_orders`, `shop_order_items`, `shop_promotions`, `shop_riders`, `shop_expenses`, `shop_service_payments`, `licenses`, `shop_credentials`, `login_attempts` and `delivery_quotes`.
- RLS is enabled on inspected tables, but several tables have no policies. Confirm server-only grants and ensure no client role can access them.
- Some shop tables have multiple overlapping policies; policy predicates and permissive/restrictive combination must be tested, not inferred from policy names.
- Prior advisor output flagged SECURITY DEFINER functions with anon/authenticated EXECUTE exposure, RLS init-plan warnings, missing FK indexes and duplicate policy groups. Exact function identities and grants must be re-read before proposing changes.
- Server requires Supabase URL, anon key, service-role key and a JWT secret of at least 32 characters. Never expose service-role/JWT secrets to browser code or commit them.

## Required work before production rollout
1. Map every route to the tables it reads/writes and the authenticated principal it trusts.
2. Prove tenant isolation: owner A cannot read/write shop B; customer A can read only their permitted order data; anonymous callers cannot access private tables.
3. Review SECURITY DEFINER functions, EXECUTE grants, search_path, owner and SQL bodies. Revoke broad grants only after callers and dependencies are understood.
4. Consolidate duplicate policies only after recording exact predicates and testing both USING and WITH CHECK semantics.
5. Add indexes for verified foreign keys and common tenant-scoped filters after reviewing query plans.
6. Add bounded pagination, stable ordering, rate limits, request validation, idempotent order/payment workflows and audit trails.
7. Verify backups and a tested restore path; establish data retention and deletion rules for customer records.
8. Run the repository's test suite and add cross-tenant security regression tests. Buildkite is the primary CI authority; do not report green without a Buildkite run.

## Non-negotiable safety rules
- Do not rename or create guessed tables; use the live catalog, migrations and route references.
- Do not modify Production RLS, functions, grants, secrets, data or Render configuration in this preparation branch.
- Do not log or commit customer PII, credentials, JWTs, payment data or service-role keys.
- Keep AUTO SHOP's database and tenant model independent from JARVIS, SAFE-ELEC and AUTO IoT PRO.

## Current completion state
This document is a preparation artifact based on inspected project metadata and server code. It does not claim that code fixes, migrations, security tests, load tests or production rollout have been completed.
