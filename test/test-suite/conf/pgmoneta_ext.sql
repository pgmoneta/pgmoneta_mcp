DROP EXTENSION IF EXISTS pgmoneta_ext;
CREATE EXTENSION pgmoneta_ext;

GRANT EXECUTE ON FUNCTION pgmoneta_ext_get_file(text) TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pgmoneta_ext_get_files(text) TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pgmoneta_ext_get_blocks(text, bigint[], integer) TO PG_REPL_USER_NAME;

GRANT pg_read_server_files TO PG_REPL_USER_NAME;

GRANT pg_checkpoint TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_switch_wal() TO PG_REPL_USER_NAME;

GRANT EXECUTE ON FUNCTION pg_read_binary_file(text, bigint, bigint, boolean) TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pg_stat_file(text, boolean) TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pg_backup_start(text, boolean) TO PG_REPL_USER_NAME;
GRANT EXECUTE ON FUNCTION pg_backup_stop(boolean) TO PG_REPL_USER_NAME;
