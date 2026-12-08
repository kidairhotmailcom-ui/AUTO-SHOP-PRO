-- AUTO SHOP PRO: owner-only access required by the current browser dashboard.
-- Apply to the AUTO-SHOP-PRO Supabase project.
-- Existing RLS policies remain enabled; these grants do not bypass RLS.

GRANT SELECT ON TABLE public.licenses TO authenticated;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'licenses'
      AND policyname = 'licenses_owner_select'
  ) THEN
    CREATE POLICY licenses_owner_select
      ON public.licenses
      FOR SELECT
      TO authenticated
      USING (
        EXISTS (
          SELECT 1
          FROM public.shops AS s
          WHERE s.license_id = licenses.id
            AND s.owner_user_id = (SELECT auth.uid())
        )
      );
  END IF;
END
$$;

-- The shop settings form updates only these columns. Do not grant UPDATE
-- on the whole shops table: is_active, license_id, owner_user_id and
-- shop_code must remain protected from owner-side edits.
GRANT UPDATE (
  shop_name,
  address,
  bank_name,
  bank_account_name,
  bank_account_number,
  delivery_enabled,
  delivery_fee
) ON TABLE public.shops TO authenticated;
