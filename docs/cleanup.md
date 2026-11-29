# Scheduled 24-Hour Cleanup in Supabase (`pg_cron`)

By default (`CLEANUP_SCHEDULED=false`), PortGate only runs expired-row deletion **lazily** during subsequent API traffic (`SessionStore.purge_expired_sessions` in `app/services/session_store.py`). That means if no new requests arrive after 24 hours, expired rows in Supabase `public.shipments` remain in the table until triggered by a future request or manual deletion.

To enforce guaranteed hourly deletion independently of API traffic, enable the hourly `pg_cron` job below in Supabase and then set `CLEANUP_SCHEDULED=true` in your deployment environment so `/privacy` reflects active scheduled pruning.

> **Important:** Do NOT enable `CLEANUP_SCHEDULED=true` until the SQL schedule below has been created and verified in your target Supabase project.

---

## 1. Manual Setup in Supabase SQL Editor

Run the following SQL manually in the **Supabase Dashboard → SQL Editor** (do **not** commit credentials or run blindly against production without reviewing backups):

```sql
-- Enable pg_cron (one-time per database; available on Supabase Pro or when pg_cron extension is enabled)
CREATE EXTENSION IF NOT EXISTS pg_cron WITH SCHEMA pg_catalog;

-- Hourly purge function: deletes expired uploaded shipment sessions (>24h) and expired rate-limit rows
CREATE OR REPLACE FUNCTION public.purge_portgate_expired_data()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  -- 1. Delete uploaded/cloned shipment sessions older than 24 hours,
  --    preserving the canonical static sample ('shreeji-po-9921') and rate-limit system rows.
  DELETE FROM public.shipments
  WHERE owner_id <> '__system_ratelimit__'
    AND session_token <> 'shreeji-po-9921'
    AND updated_at < (now() - interval '24 hours');

  -- 2. Delete expired Supabase-backed rate-limit counter rows.
  DELETE FROM public.shipments
  WHERE owner_id = '__system_ratelimit__'
    AND session_token LIKE '__rl__::%'
    AND (audit_payload->>'expires_at') IS NOT NULL
    AND (audit_payload->>'expires_at')::timestamptz < now();
END;
$$;

-- Unschedule prior job if re-applying, then schedule hourly execution at minute 5
SELECT cron.unschedule('portgate_hourly_cleanup')
WHERE EXISTS (
  SELECT 1 FROM cron.job WHERE jobname = 'portgate_hourly_cleanup'
);

SELECT cron.schedule(
  'portgate_hourly_cleanup',
  '5 * * * *',
  $$SELECT public.purge_portgate_expired_data();$$
);
```

### Verify & Test Manually

```sql
-- Inspect registered cron jobs
SELECT jobid, jobname, schedule, active FROM cron.job WHERE jobname = 'portgate_hourly_cleanup';

-- Run one immediate manual sweep to test
SELECT public.purge_portgate_expired_data();

-- Check recent cron execution history
SELECT jobid, runid, status, return_message, start_time, end_time
FROM cron.job_run_details
ORDER BY start_time DESC
LIMIT 10;
```

### Flip Environment Flag After Verification

Once `cron.job` confirms `portgate_hourly_cleanup` is `active = true`, set:

- `CLEANUP_SCHEDULED=true` in Vercel (`portgate-fe`) and/or Render (`portgate-be`).

---

## 2. Optional 12-Month Feedback Purge (Matches `/privacy` Section 2)

```sql
DELETE FROM public.feedback
WHERE created_at < (now() - interval '12 months');
```

---

## 3. When to Prefer Vercel Cron (`/api/cron/purge` + `CRON_SECRET`) vs `pg_cron`

| Option | Best When | Trade-offs |
|---|---|---|
| **Supabase `pg_cron`** | All persistent state is in Supabase Postgres and your Supabase project has `pg_cron` enabled. | Runs inside Postgres with zero web-tier cold start, no public HTTP endpoint, and no secret rotation needed. Unavailable on some restricted tiers if `pg_cron` cannot be enabled. |
| **Vercel `/api/cron/purge` + `CRON_SECRET`** | `pg_cron` is unavailable on your database tier, or cleanup must also call external APIs / flush non-Postgres stores (e.g., Upstash keys or object buckets). | Requires protecting the HTTP route strictly with `Authorization: Bearer $CRON_SECRET`, keeping `SUPABASE_SERVICE_ROLE_KEY` server-only, and configuring `vercel.json` cron schedules. |
