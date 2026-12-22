from pathlib import Path

SQL = (Path(__file__).parents[1] / "migrations" / "001_initial_schema.sql").read_text()


def test_all_sensitive_tables_enable_rls():
    for table in ("profiles", "sessions", "otp_codes", "files", "audit_log", "rate_limits"):
        assert f"alter table public.{table} enable row level security;" in SQL.lower()


def test_storage_bucket_is_private():
    assert "'vault', 'vault', false" in SQL


def test_no_client_access_policies_are_created():
    assert "create policy" not in SQL.lower()
