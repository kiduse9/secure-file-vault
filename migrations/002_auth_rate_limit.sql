-- Atomic fixed-window limiter. Only the trusted backend service role may execute it.
create or replace function public.consume_rate_limit(
    p_subject_digest bytea,
    p_action text,
    p_limit integer,
    p_window_seconds integer
) returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
    v_window timestamptz;
    v_count integer;
begin
    if p_limit < 1 or p_window_seconds < 1 or p_window_seconds > 86400 then
        raise exception 'invalid rate limit parameters';
    end if;

    v_window := to_timestamp(
        floor(extract(epoch from clock_timestamp()) / p_window_seconds) * p_window_seconds
    );

    insert into public.rate_limits(subject_digest, action, window_started_at, request_count)
    values (p_subject_digest, p_action, v_window, 1)
    on conflict (subject_digest, action, window_started_at)
    do update set request_count = public.rate_limits.request_count + 1
    returning request_count into v_count;

    return v_count <= p_limit;
end;
$$;

revoke all on function public.consume_rate_limit(bytea, text, integer, integer) from public;
revoke all on function public.consume_rate_limit(bytea, text, integer, integer) from anon, authenticated;
grant execute on function public.consume_rate_limit(bytea, text, integer, integer) to service_role;
