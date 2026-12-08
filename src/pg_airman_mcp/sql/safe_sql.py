from __future__ import annotations

import asyncio
import logging
import os
import re
from typing import Any, ClassVar, LiteralString

import pglast
from pglast.ast import (
    A_ArrayExpr,
    A_Const,
    A_Expr,
    A_Indices,
    A_Indirection,
    A_Star,
    Alias,
    BitString,
    Boolean,
    BooleanTest,
    BoolExpr,
    CaseExpr,
    CaseWhen,
    CoalesceExpr,
    CollateClause,
    ColumnRef,
    CommentStmt,
    CommonTableExpr,
    DefElem,
    ExplainStmt,
    Float,
    FromExpr,
    FuncCall,
    GroupingFunc,
    GroupingSet,
    Integer,
    JoinExpr,
    MinMaxExpr,
    NamedArgExpr,
    Node,
    NullTest,
    ParamRef,
    RangeFunction,
    RangeSubselect,
    RangeTableFunc,
    RangeTableFuncCol,
    RangeTableSample,
    RangeVar,
    RawStmt,
    ResTarget,
    RowCompareExpr,
    RowExpr,
    ScalarArrayOpExpr,
    SelectStmt,
    SortBy,
    SortGroupClause,
    SQLValueFunction,
    String,
    SubLink,
    TableFunc,
    TableSampleClause,
    TargetEntry,
    TypeCast,
    TypeName,
    VariableShowStmt,
    WindowClause,
    WindowDef,
    WindowFunc,
    WithClause,
)
from pglast.enums import A_Expr_Kind
from psycopg.sql import SQL, Composable, Literal

from .sql_driver import RestrictedFields, SqlDriver

logger = logging.getLogger(__name__)


class SafeSqlDriver(SqlDriver):
    """
    A wrapper around any SqlDriver that only allows
    SELECT, EXPLAIN SELECT, and SHOW queries.

    Uses pglast to parse and validate SQL statements before execution.
    All other statement types (DDL, DML etc) are rejected.
    Performs deep validation of the query tree to prevent unsafe operations.
    """

    # Pattern to validate LIKE expressions
    # must either start with % or end with %, but not both
    LIKE_PATTERN = re.compile(r"^[^%]+%$")

    ALLOWED_STMT_TYPES: ClassVar[set[type]] = {
        SelectStmt,
        ExplainStmt,
        VariableShowStmt,
    }

    ALLOWED_FUNCTIONS: ClassVar[set[str]] = {
        # Aggregate functions
        "array_agg",
        "avg",
        "bit_and",
        "bit_or",
        "bool_and",
        "bool_or",
        "count",
        "every",
        "json_agg",
        "jsonb_agg",
        "json_object_agg",
        "jsonb_object_agg",
        "max",
        "min",
        "string_agg",
        "sum",
        "xmlagg",
        # Mathematical functions
        "abs",
        "cbrt",
        "ceil",
        "ceiling",
        "degrees",
        "div",
        "erf",
        "erfc",
        "exp",
        "factorial",
        "floor",
        "gcd",
        "lcm",
        "ln",
        "log",
        "log10",
        "min_scale",
        "mod",
        "pi",
        "power",
        "radians",
        "random",
        "random_normal",
        "round",
        "scale",
        "sign",
        "sqrt",
        "trim_scale",
        "trunc",
        "width_bucket",
        # Trigonometric functions
        "acos",
        "acosd",
        "asin",
        "asind",
        "atan",
        "atand",
        "atan2",
        "atan2d",
        "cos",
        "cosd",
        "cot",
        "cotd",
        "sin",
        "sind",
        "tan",
        "tand",
        # Hyperbolic functions
        "sinh",
        "cosh",
        "tanh",
        "asinh",
        "acosh",
        "atanh",
        # Array functions and operators
        "array",
        "array_append",
        "array_cat",
        "array_dims",
        "array_fill",
        "array_length",
        "array_lower",
        "array_ndims",
        "array_position",
        "array_positions",
        "array_prepend",
        "array_remove",
        "array_replace",
        "array_sample",
        "array_shuffle",
        "array_to_string",
        "array_upper",
        "cardinality",
        "string_to_array",
        "trim_array",
        "unnest",
        "any",
        # String functions
        "ascii",
        "bit_length",
        "btrim",
        "char_length",
        "character_length",
        "chr",
        "concat",
        "concat_ws",
        "convert",
        "convert_from",
        "convert_to",
        "decode",
        "encode",
        "format",
        "initcap",
        "left",
        "length",
        "lower",
        "lpad",
        "ltrim",
        "md5",
        "normalize",
        "octet_length",
        "overlay",
        "parse_ident",
        "position",
        "quote_ident",
        "quote_literal",
        "quote_nullable",
        "repeat",
        "replace",
        "reverse",
        "right",
        "rpad",
        "rtrim",
        "split_part",
        "starts_with",
        "string_to_table",
        "strpos",
        "substr",
        "substring",
        "to_ascii",
        "to_bin",
        "to_hex",
        "to_oct",
        "translate",
        "trim",
        "upper",
        "unistr",
        "unicode_assigned",
        # Pattern matching functions
        "regexp_match",
        "regexp_matches",
        "regexp_replace",
        "regexp_split_to_array",
        "regexp_split_to_table",
        "regexp_substr",
        "regexp_count",
        "regexp_instr",
        "regexp_like",
        # Type casting functions
        "regclass",
        "to_char",
        "to_date",
        "to_number",
        "to_timestamp",
        # Information functions
        "current_catalog",
        "current_database",
        "current_query",
        "current_role",
        "current_schema",
        "current_schemas",
        "current_setting",
        "current_user",
        "pg_backend_pid",
        "pg_blocking_pids",
        "pg_conf_load_time",
        "pg_current_logfile",
        "pg_jit_available",
        "pg_safe_snapshot_blocking_pids",
        "pg_trigger_depth",
        "session_user",
        "system_user",
        "user",
        "version",
        "unicode_version",
        "icu_unicode_version",
        # Database object information functions
        "pg_column_size",
        "pg_column_compression",
        "pg_column_toast_chunk_id",
        "pg_database_size",
        "pg_indexes_size",
        "pg_get_indexdef",
        "pg_relation_filenode",
        "pg_relation_size",
        "pg_size_bytes",
        "pg_size_pretty",
        "pg_table_size",
        "pg_tablespace_size",
        "pg_total_relation_size",
        # Security privilege check functions
        "has_any_column_privilege",
        "has_column_privilege",
        "has_database_privilege",
        "has_foreign_data_wrapper_privilege",
        "has_function_privilege",
        "has_language_privilege",
        "has_parameter_privilege",
        "has_schema_privilege",
        "has_sequence_privilege",
        "has_server_privilege",
        "has_table_privilege",
        "has_tablespace_privilege",
        "has_type_privilege",
        "pg_has_role",
        "row_security_active",
        # JSON functions
        "json",
        "json_array_length",
        "jsonb_array_length",
        "json_each",
        "jsonb_each",
        "json_each_text",
        "jsonb_each_text",
        "json_extract_path",
        "jsonb_extract_path",
        "json_extract_path_text",
        "jsonb_extract_path_text",
        "json_object_keys",
        "jsonb_object_keys",
        "json_array_elements",
        "jsonb_array_elements",
        "json_array_elements_text",
        "jsonb_array_elements_text",
        "json_typeof",
        "jsonb_typeof",
        "json_strip_nulls",
        "jsonb_strip_nulls",
        "jsonb_set",
        "jsonb_set_path",
        "jsonb_set_lax",
        "jsonb_pretty",
        "json_build_array",
        "jsonb_build_array",
        "json_build_object",
        "jsonb_build_object",
        "json_object",
        "jsonb_object",
        "json_scalar",
        "json_serialize",
        "json_populate_record",
        "jsonb_populate_record",
        "jsonb_populate_record_valid",
        "json_populate_recordset",
        "jsonb_populate_recordset",
        "json_to_record",
        "jsonb_to_record",
        "json_to_recordset",
        "jsonb_to_recordset",
        "jsonb_insert",
        "jsonb_path_exists",
        "jsonb_path_match",
        "jsonb_path_query",
        "jsonb_path_query_array",
        "jsonb_path_query_first",
        "jsonb_path_exists_tz",
        "jsonb_path_match_tz",
        "jsonb_path_query_tz",
        "jsonb_path_query_array_tz",
        "jsonb_path_query_first_tz",
        "jsonbv_typeof",
        "to_json",
        "to_jsonb",
        "array_to_json",
        "row_to_json",
        # Object Info
        "pg_get_expr",
        "pg_get_functiondef",
        "pg_get_function_arguments",
        "pg_get_function_identity_arguments",
        "pg_get_function_result",
        "pg_get_catalog_foreign_keys",
        "pg_get_constraintdef",
        "pg_get_userbyid",
        "pg_get_keywords",
        "pg_get_partkeydef",
        # Encoding Functions
        "pg_basetype",
        "pg_client_encoding",
        "pg_encoding_to_char",
        "pg_char_to_encoding",
        # Validity Checking
        "pg_input_is_valid",
        "pg_input_error_info",
        # Object Definition/Information Functions
        "pg_get_serial_sequence",
        "pg_get_viewdef",
        "pg_get_ruledef",
        "pg_get_triggerdef",
        "pg_get_statisticsobjdef",
        # Type Information and Conversion
        "pg_typeof",
        "format_type",
        "to_regtype",
        "to_regtypemod",
        # Object Name/OID Translation
        "to_regclass",
        "to_regcollation",
        "to_regnamespace",
        "to_regoper",
        "to_regoperator",
        "to_regproc",
        "to_regprocedure",
        "to_regrole",
        # Index Property Functions
        "pg_index_column_has_property",
        "pg_index_has_property",
        "pg_indexam_has_property",
        # Schema Visibility Functions
        "pg_collation_is_visible",
        "pg_conversion_is_visible",
        "pg_function_is_visible",
        "pg_opclass_is_visible",
        "pg_operator_is_visible",
        "pg_opfamily_is_visible",
        "pg_statistics_obj_is_visible",
        "pg_table_is_visible",
        "pg_ts_config_is_visible",
        "pg_ts_dict_is_visible",
        "pg_ts_parser_is_visible",
        "pg_ts_template_is_visible",
        "pg_type_is_visible",
        # Date/Time Functions
        "age",  # When used with timestamp arguments (not transaction IDs)
        "clock_timestamp",
        "current_date",
        "current_time",
        "current_timestamp",
        "date_part",
        "date_trunc",
        "extract",
        "isfinite",
        "justify_days",
        "justify_hours",
        "justify_interval",
        "localtime",
        "localtimestamp",
        "make_date",
        "make_interval",
        "make_time",
        "make_timestamp",
        "make_timestamptz",
        "now",
        "statement_timestamp",
        "timeofday",
        "transaction_timestamp",
        # Additional Type Conversion
        "cast",
        "text",
        "bool",
        "int2",
        "int4",
        "int8",
        "float4",
        "float8",
        "numeric",
        "date",
        "time",
        "timetz",
        "timestamp",
        "timestamptz",
        "interval",
        # ACL functions
        "acldefault",
        "aclexplode",
        "makeaclitem",
        # System/Configuration Information
        "pg_tablespace_location",  # Exposes filesystem paths
        "pg_tablespace_databases",  # Exposes system-wide information
        "pg_settings_get_flags",  # Exposes configuration details
        "pg_options_to_table",  # Exposes internal storage options
        # Transaction/WAL Information
        "pg_current_snapshot",  # Exposes transaction snapshots
        "pg_snapshot_xip",  # Exposes in-progress transactions
        "pg_xact_commit_timestamp",  # Transaction timestamp details
        # Control Data Functions
        "pg_control_checkpoint",  # Internal checkpoint state
        "pg_control_system",  # Control file state
        "pg_control_init",  # Cluster initialization state
        "pg_control_recovery",  # Recovery state
        # WAL Functions
        "pg_get_wal_summarizer_state",  # WAL summarizer state
        # Network Information
        "inet_client_addr",  # Client network details
        "inet_client_port",  # Client port information
        "inet_server_addr",  # Server network details
        "inet_server_port",  # Server port information
        # Temporary Schema Information
        "pg_my_temp_schema",  # Exposes temp schema OIDs
        "pg_is_other_temp_schema",  # Shows other sessions' temp schemas
        # Notification/Channel Information
        "pg_listening_channels",  # Shows active notification channels
        "pg_notification_queue_usage",  # Exposes notification queue state
        # Server State Information
        "pg_postmaster_start_time",  # Shows server start time
        # Recovery Information Functions (safe ones)
        "pg_is_in_recovery",
        # Hypopg functions
        "hypopg_create_index",
        "hypopg_reset",
        "hypopg_relation_size",
        "hypopg_list_indexes",
        "hypopg_get_indexdef",
        "hypopg_hide_index",
        "hypopg_unhide_index",
        # XML Functions (read-only)
        "xml",
        "xmlcomment",
        "xmlconcat",
        "xmlelement",
        "xmlforest",
        "xmlpi",
        "xmlroot",
        "xmlexists",
        "xml_is_well_formed",
        "xml_is_well_formed_document",
        "xml_is_well_formed_content",
        "xpath",
        "xpath_exists",
        "xmltable",
        "xmlnamespaces",
        # Network/IP Address Functions
        "abbrev",
        "broadcast",
        "cidr_split",
        "family",
        "host",
        "hostmask",
        "inet_merge",
        "inet_same_family",
        "macaddr8_set7bit",
        "masklen",
        "netmask",
        "network",
        "set_bit",
        "set_masklen",
        # Full-Text Search Functions
        "array_to_tsvector",
        "get_current_ts_config",
        "numnode",
        "plainto_tsquery",
        "phraseto_tsquery",
        "querytree",
        "setweight",
        "strip",
        "to_tsquery",
        "to_tsvector",
        "ts_debug",
        "ts_delete",
        "ts_filter",
        "ts_headline",
        "ts_lexize",
        "ts_parse",
        "ts_rank",
        "ts_rank_cd",
        "ts_token_type",
        "tsvector_to_array",
        "websearch_to_tsquery",
        # Range Functions
        "isempty",
        "lower_inc",
        "upper_inc",
        "lower_inf",
        "upper_inf",
        "range_merge",
        # Geometry Functions
        "area",
        "center",
        "diameter",
        "height",
        "isclosed",
        "isopen",
        "npoints",
        "pclose",
        "popen",
        "radius",
        "width",
        # UUID Functions
        "gen_random_uuid",
        # Enum Functions
        "enum_first",
        "enum_last",
        "enum_range",
        # Sequence Functions (read-only)
        "currval",
        "lastval",
        # pg_trgm Functions
        "similarity",
        "show_trgm",
        "show_limit",
        "word_similarity",
        "strict_word_similarity",
        # pg_crypto Functions (read-only)
        "digest",
        "hmac",
        "encrypt",
        "gen_salt",
        "crypt",
        # earthdistance/cube Functions
        "earth_distance",
        "earth_box",
        "ll_to_earth",
        "earth_to_ll",
        "cube_distance",
        # fuzzystrmatch Functions
        "soundex",
        "difference",
        "levenshtein",
        "metaphone",
        "dmetaphone",
        # Window functions
        "row_number",
        "rank",
        "dense_rank",
        "percent_rank",
        "cume_dist",
        "ntile",
        "lag",
        "lead",
        "first_value",
        "last_value",
        "nth_value",
        # AIDB Semantic KB Functions
        "aidb.get_entity_definitions",
        "aidb.get_metadata",
        "aidb.list_semantic_kbs",
        "aidb.refresh_semantic_kb",
        "aidb.semantic_kb_stats",
        # AIDB Semantic Alias Functions (read/execute only; writes go through
        # dedicated tools gated by ALLOW_ALIAS_WRITE_IN_RESTRICTED)
        "aidb.alias_param",
        "aidb.alias_params",
        "aidb.execute_semantic_alias",
        "aidb.get_semantic_aliases",
        "aidb.search_semantic_aliases",
    }

    # A field name is one identifier, even when its spelling contains a dot.
    ALLOWED_FIELD_FUNCTIONS: ClassVar[frozenset[str]] = frozenset(
        name for name in ALLOWED_FUNCTIONS if "." not in name
    )

    ALLOWED_NODE_TYPES: ClassVar[set[type]] = ALLOWED_STMT_TYPES | {
        # Basic SELECT components
        ResTarget,
        ColumnRef,
        A_Star,
        A_Const,
        A_Expr,
        BoolExpr,
        BooleanTest,
        NullTest,
        RangeVar,
        JoinExpr,
        FromExpr,
        WithClause,
        CommonTableExpr,
        # Basic operators
        SubLink,
        MinMaxExpr,
        RowExpr,
        # EXPLAIN components
        ExplainStmt,
        DefElem,
        # SHOW components
        VariableShowStmt,
        # Sorting/grouping
        SortBy,
        SortGroupClause,
        # Constants and basic types
        Integer,
        Float,
        String,
        BitString,
        Boolean,
        RawStmt,
        ParamRef,
        SQLValueFunction,
        # Function calls and type casting
        FuncCall,
        TypeCast,
        DefElem,
        TypeName,
        Alias,
        CaseExpr,
        CaseWhen,
        RangeSubselect,
        CoalesceExpr,
        NamedArgExpr,
        RangeFunction,
        A_ArrayExpr,
        # Window functions
        WindowFunc,
        WindowDef,
        WindowClause,
        # Table functions
        TableFunc,
        RangeTableFunc,
        RangeTableFuncCol,
        # Array access
        A_Indirection,
        A_Indices,
        # GROUPING SETS, CUBE, ROLLUP
        GroupingSet,
        GroupingFunc,
        # Table sampling
        RangeTableSample,
        TableSampleClause,
        # Row comparison
        RowCompareExpr,
        # Collation
        CollateClause,
        # Others
        TargetEntry,
        # Additional expression types
        ScalarArrayOpExpr,  # ARRAY[...] @> or <@ operators
    }

    def __init__(self, sql_driver: SqlDriver, timeout: float | None = None):
        """Initialize with an underlying SQL driver and optional timeout.

        Args:
            sql_driver: The underlying SQL driver to wrap
            timeout: Optional timeout in seconds for query execution
        """
        self.sql_driver = sql_driver
        self.timeout = timeout

    def _validate_node(self, node: Node, fields: RestrictedFields) -> None:
        """Recursively validate a node and all its children"""
        # Check if node type is allowed
        if not isinstance(node, tuple(self.ALLOWED_NODE_TYPES)):
            raise ValueError(f"Node type {type(node)} is not allowed")

        # Validate LIKE patterns
        if isinstance(node, A_Expr) and node.kind in (
            A_Expr_Kind.AEXPR_LIKE,
            A_Expr_Kind.AEXPR_ILIKE,
        ):
            # Get the right-hand side of the LIKE expression (the pattern)
            if (
                isinstance(node.rexpr, A_Const)
                and isinstance(node.rexpr.val, String)
                and node.rexpr.val.sval is not None
            ):
                # Nothing to do for now
                pass
            else:
                raise ValueError("LIKE pattern must be a constant string")

        # Validate function calls
        if isinstance(node, FuncCall):
            name_parts = node.funcname or ()
            if any(not isinstance(part, String) for part in name_parts):
                raise ValueError("Invalid function name")
            parts = tuple(
                str(part.sval) for part in name_parts if isinstance(part, String)
            )
            if len(parts) == 2 and parts[0] == "pg_catalog":
                parts = parts[1:]
            if (
                any("." in part for part in parts)
                or ".".join(parts) not in self.ALLOWED_FUNCTIONS
            ):
                raise ValueError(f"Function {'.'.join(parts)} is not allowed")

        if isinstance(node, A_Indirection):
            for item in node.indirection or ():
                if (
                    isinstance(item, String)
                    and item.sval not in self.ALLOWED_FIELD_FUNCTIONS
                ):
                    fields.fields.add(str(item.sval))
        if isinstance(node, ColumnRef) and node.fields and len(node.fields) >= 2:
            last = node.fields[-1]
            if (
                isinstance(last, String)
                and last.sval not in self.ALLOWED_FIELD_FUNCTIONS
            ):
                fields.columns.add(str(last.sval))
        if isinstance(node, RangeFunction):
            fields.has_range_function = True

        # Reject SELECT statements with locking clauses
        if isinstance(node, SelectStmt) and getattr(node, "lockingClause", None):
            raise ValueError("Locking clause on select is prohibited")

        # Reject EXPLAIN ANALYZE statements
        if isinstance(node, ExplainStmt):
            for option in node.options or []:
                if isinstance(option, DefElem) and option.defname == "analyze":
                    raise ValueError("EXPLAIN ANALYZE is not supported")

        # Recursively validate all attributes that might be nodes
        for attr_name in node:
            # Skip private attributes and methods
            if attr_name.startswith("_"):
                continue

            try:
                attr = getattr(node, attr_name)
            except AttributeError:
                # Skip attributes that don't exist (this is normal in pglast)
                continue

            self._validate_child(attr, fields)

    def _validate_child(self, child: object, fields: RestrictedFields) -> None:
        if isinstance(child, Node):
            self._validate_node(child, fields)
        elif isinstance(child, list | tuple):
            # RangeFunction.functions stores calls and column definitions in pairs.
            for item in child:
                self._validate_child(item, fields)

    @staticmethod
    def _normalize_placeholders(query: str) -> str:
        """Replace psycopg %s placeholders with $N for pglast parsing."""
        result = []
        i = 0
        n = 1
        while i < len(query):
            if query[i] == "%" and i + 1 < len(query) and query[i + 1] == "s":
                result.append(f"${n}")
                n += 1
                i += 2
            else:
                result.append(query[i])
                i += 1
        return "".join(result)

    def _validate(
        self, query: str, fields: RestrictedFields | None = None
    ) -> RestrictedFields:
        if fields is None:
            fields = RestrictedFields()
        try:
            for stmt in pglast.parse_sql(query):
                if (
                    not isinstance(stmt, RawStmt)
                    or type(stmt.stmt) not in self.ALLOWED_STMT_TYPES
                ):
                    raise ValueError(
                        "Restricted SQL supports SELECT, EXPLAIN SELECT and SHOW"
                    )
                self._validate_node(stmt, fields)
        except pglast.parser.ParseError as exc:
            raise ValueError("Failed to parse SQL statement") from exc
        except ValueError as exc:
            raise ValueError("Error validating query") from exc
        return fields

    async def execute_query(
        self,
        query: LiteralString,
        params: list[Any] | None = None,
        force_readonly: bool = True,  # Always enforced by this wrapper.
        *,
        restricted_fields: RestrictedFields | None = None,
    ) -> list[SqlDriver.RowResult] | None:
        """Execute a query after validating it is safe"""
        fields = self._validate(
            self._normalize_placeholders(query) if params else query, restricted_fields
        )
        try:
            async with asyncio.timeout(self.timeout or None):
                tagged: LiteralString = f"/* enterprisedb */ {query}"
                if fields.fields or fields.columns:
                    return await self.sql_driver.execute_query(
                        tagged,
                        params=params,
                        force_readonly=True,
                        restricted_fields=fields,
                    )
                return await self.sql_driver.execute_query(
                    tagged, params=params, force_readonly=True
                )
        except TimeoutError as exc:
            raise ValueError(
                f"Query execution timed out after {self.timeout} seconds "
                "in restricted mode."
            ) from exc

    @staticmethod
    def sql_to_query(sql: Composable) -> str:
        """Convert a SQL string to a query string."""
        return sql.as_string()

    @staticmethod
    def param_sql_to_query(query: str, params: list[Any]) -> str:
        """Convert a SQL string to a query string."""
        # Convert each parameter to a Literal only if it's not already a Composable
        sql_params = [p if isinstance(p, Composable) else Literal(p) for p in params]

        return SafeSqlDriver.sql_to_query(
            SQL(query).format(*sql_params)  # type: ignore
        )

    @staticmethod
    async def execute_param_query(
        sql_driver: SqlDriver, query: LiteralString, params: list[Any] | None = None
    ) -> list[SqlDriver.RowResult] | None:
        """Execute a query after validating it is safe"""
        if params:
            query_params = SafeSqlDriver.param_sql_to_query(query, params)
            return await sql_driver.execute_query(query_params)  # type: ignore
        else:
            return await sql_driver.execute_query(query)

    # Public validation method (wraps internal protected method)
    def validate_sql(self, query: str) -> None:
        """Validate offline only when the AST suffices to decide."""
        fields = self._validate(query)
        if fields.fields or fields.columns:
            raise ValueError(
                "Field references require a database catalog check during execution"
            )


# --- Metadata helpers ----------------------------------------------------
def _quote_ident(name: str) -> str:
    """Safely quote a PostgreSQL identifier.

    Doubles internal double quotes and wraps the identifier in double quotes.
    Assumes the input is a simple identifier part (schema/table/column).
    """
    return '"' + name.replace('"', '""') + '"'


def _quote_comment(text: str | None) -> str:
    """Return a safely quoted SQL literal for a COMMENT string.

    Postgres COMMENT ON requires either a single-quoted string literal or NULL.
    Parameter placeholders (e.g. %s / $1) are not accepted by Postgres grammar
    here, so we must inline a literal while preventing injection.

    We escape single quotes by doubling them per SQL standard.
    If text is None, we return NULL (to clear the comment).
    """
    if text is None:
        return "NULL"
    if "\\" in text:
        return "E'" + text.replace("\\", "\\\\").replace("'", "''") + "'"
    return "'" + text.replace("'", "''") + "'"


# Environment-controlled flag (default true) for allowing comments in restricted mode
ALLOW_COMMENT_IN_RESTRICTED = (
    os.getenv("ALLOW_COMMENT_IN_RESTRICTED", "true").lower() == "true"
)

# Environment-controlled flag (default false) for allowing semantic alias
# write operations (create/delete) in restricted mode
ALLOW_ALIAS_WRITE_IN_RESTRICTED = (
    os.getenv("ALLOW_ALIAS_WRITE_IN_RESTRICTED", "false").lower() == "true"
)

# Metadata allowlist (extendable for future operations)
SAFE_METADATA_ALLOWLIST: dict[str, bool] = {
    "COMMENT": True,  # Enable COMMENT ON statements through helper
}


async def execute_comment_on(
    sql_driver: SqlDriver | SafeSqlDriver,
    kind: str,
    identifiers: list[str],
    comment: str | None,
    *,
    max_length: int = 5000,
) -> None:
    """Execute a COMMENT ON statement safely.

    Args:
        sql_driver: SqlDriver or SafeSqlDriver instance.
        kind: One of TABLE, VIEW, COLUMN.
        identifiers: Ordered identifier parts (schema, table[, column]).
        comment: Comment text, or None to remove the comment.
        max_length: Optional cap on comment length.
    """
    normalized_kind = kind.upper()
    if normalized_kind not in {"TABLE", "VIEW", "COLUMN"}:
        raise ValueError(f"Unsupported COMMENT object kind: {kind}")
    if len(identifiers) == 0:
        raise ValueError("At least one identifier is required")
    if any(part is None or part == "" for part in identifiers):
        raise ValueError("Identifier parts must be non-empty strings")
    if comment is not None and len(comment) > max_length:
        raise ValueError(f"Comment exceeds maximum length of {max_length} characters")

    qualified = ".".join(_quote_ident(p) for p in identifiers)
    comment_literal = "NULL" if comment is None else _quote_comment(comment)
    query = f"COMMENT ON {normalized_kind} {qualified} IS {comment_literal}"

    # If restricted mode, optionally disallow metadata writes and validate
    if isinstance(sql_driver, SafeSqlDriver):
        if not (
            ALLOW_COMMENT_IN_RESTRICTED
            and SAFE_METADATA_ALLOWLIST.get("COMMENT", False)
        ):
            raise ValueError("COMMENT ON is not permitted in restricted mode")
        # Build sanitized validation query with empty literal to validate structure
        sanitized_query = f"COMMENT ON {normalized_kind} {qualified} IS ''"
        statements = pglast.parse_sql(sanitized_query)
        if len(statements) != 1 or not isinstance(statements[0].stmt, CommentStmt):
            raise ValueError("Invalid metadata comment")
        underlying = sql_driver.sql_driver
        comment_info = "NULL" if comment is None else f"length={len(comment)}"
        logger.info(
            f"COMMENT ON {normalized_kind} {qualified} {comment_info} "
            "in restricted mode"
        )
    else:
        underlying = sql_driver

    # No parameters: comment already safely inlined.
    await underlying.execute_query(query, None, force_readonly=False)  # type: ignore[arg-type]
