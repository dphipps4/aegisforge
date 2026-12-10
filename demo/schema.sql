-- The demonstration product's tables. Run once on the data server as a superuser, after
-- db/schema.sql and db/roles.sql. Idempotent. It does not edit anything in db/.

-- The product's one table. Lives in the product's own (public) schema, so the Read-only rung treats
-- it like any product data: svc_app is a member of app_rw (read and write) or app_ro (read only).
CREATE TABLE IF NOT EXISTS public.notes (
    id         bigserial PRIMARY KEY,
    body       text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 280),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notes_created_idx ON public.notes (id DESC);

GRANT SELECT, INSERT, UPDATE, DELETE ON public.notes TO app_rw;
GRANT USAGE ON SEQUENCE public.notes_id_seq TO app_rw;
GRANT SELECT ON public.notes TO app_ro;

-- THE LIVE COUNT. The front page shows how many attacks were blocked this month. The product's
-- login must NOT be able to read the alert table (it holds every detector's raw events), so it reads
-- a VIEW that exposes one number. The view runs with its owner's rights (a view's default), and the
-- login is granted SELECT on the view and on nothing else in the aegis schema.
CREATE OR REPLACE VIEW public.attacks_blocked_this_month WITH (security_barrier = true) AS
    SELECT count(*)::bigint AS blocked
    FROM aegis.alert
    WHERE state = 'blocked'
      AND at >= date_trunc('month', now());

REVOKE ALL ON public.attacks_blocked_this_month FROM PUBLIC;
GRANT SELECT ON public.attacks_blocked_this_month TO app_rw, app_ro;
