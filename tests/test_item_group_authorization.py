# -*- coding: utf-8 -*-
"""Authorization tests for the item group list.

These tests fail while the vulnerability is present. They call
``posawesome.posawesome.api.posapp.get_items_groups`` the way Frappe serves
``/api/method/posawesome.posawesome.api.posapp.get_items_groups``:

* ``@frappe.whitelist()`` registers the method for signed-in users and does
  not register it for Guest (frappe ``whitelist`` and ``handler.is_whitelisted``,
  version-13 commit ae360132 and version-12 commit 57e3c889).
* ``hooks.py`` does not override the method.
* ``Database.sql`` executes the statement and does not check DocType
  permissions (frappe ``database.py`` ``Database.sql``).

Item Group permissions are the ERPNext version-13 DocType rows at commit
48b0f0da (``erpnext/setup/doctype/item_group/item_group.json``): read for
Stock Manager, Stock User, Item Manager, Sales User, Purchase User, and
Accounts User; select (names only) for Customer. POS Profile read at that
commit is Accounts Manager and Accounts User. POS Item Group and POS Profile
User are child tables, and Frappe ``has_permission`` allows child tables
before the role check.

``get_items_groups`` is the only whitelisted method that queries
``tabItem Group``. ``get_customer_names`` and the sales-invoice queries in
``pos_closing_shift.py`` use the same unscoped SQL style for other tables and
are not part of this finding.

Run from the repository root:

    python3 -m unittest tests.test_item_group_authorization
"""

from __future__ import unicode_literals

import importlib.util
import os
import re
import sqlite3
import sys
import types
import unittest
import inspect


# ERPNext Item Group permissions, item_group.json at 48b0f0da.
# "select" lets a permission-checked list return names. "read" is absent
# for Customer. Roles that are not listed have neither.
ITEM_GROUP_PERMISSIONS = {
    "Stock Manager": {"read": 1},
    "Stock User": {"read": 1},
    "Item Manager": {"read": 1},
    "Sales User": {"read": 1},
    "Purchase User": {"read": 1},
    "Accounts User": {"read": 1},
    "Customer": {"select": 1},
}

# POS Profile permissions, pos_profile.json at the same ERPNext commit.
POS_PROFILE_PERMISSIONS = {
    "Accounts Manager": {"read": 1},
    "Accounts User": {"read": 1},
}

CHILD_TABLES = {"POS Item Group", "POS Profile User"}

DOCTYPE_PERMISSIONS = {
    "Item Group": ITEM_GROUP_PERMISSIONS,
    "POS Profile": POS_PROFILE_PERMISSIONS,
}


class PermissionError(Exception):
    pass


class ValidationError(Exception):
    pass


class _dict(dict):
    def __getattr__(self, key):
        return self.get(key)

    def __setattr__(self, key, value):
        self[key] = value


def _module(name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


# Installed before the app import. posawesome/__init__.py imports frappe
# as soon as the package loads.
frappe = _module("frappe")
frappe.__path__ = []
frappe.__package__ = "frappe"
frappe._dict = _dict
frappe.PermissionError = PermissionError
frappe.ValidationError = ValidationError
frappe.whitelisted = []
frappe.guest_methods = []
frappe.xss_safe_methods = []
frappe.allowed_http_methods_for_whitelisted_func = {}
frappe.conf = _dict(allow_tests=0, logging=0, db_type="sqlite")
frappe.flags = _dict(in_migrate=False)
frappe.local = _dict(before_commit=[], rollback_observers=[])
frappe._ = lambda message, *args, **kwargs: message


def whitelist(allow_guest=False, xss_safe=False, methods=None):
    """Frappe whitelist (frappe/__init__.py around the decorator at v13 ae360132)."""
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def innerfn(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
            if xss_safe:
                frappe.xss_safe_methods.append(fn)
        return fn

    return innerfn


def is_whitelisted(method):
    """Frappe handler.is_whitelisted. Guest is rejected unless allow_guest."""
    if frappe.session["user"] == "Guest":
        if method not in frappe.guest_methods:
            frappe.throw("Not permitted", frappe.PermissionError)
        return

    if method not in frappe.whitelisted:
        frappe.throw("Not permitted", frappe.PermissionError)


def is_valid_http_method(method):
    http_method = frappe.local.request.method
    if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
        frappe.throw("Not permitted", frappe.PermissionError)


def call(fn, *args, **kwargs):
    """Frappe call: drop arguments the function does not accept, including
    ignore_permissions and flags, which the client must not be able to set.
    """
    if isinstance(fn, str):
        raise AssertionError("string call targets are not used by this test")
    try:
        parameters = inspect.signature(fn).parameters
        has_varkw = any(
            parameter.kind == inspect.Parameter.VAR_KEYWORD
            for parameter in parameters.values()
        )
    except (TypeError, ValueError):
        parameters = {}
        has_varkw = True
    accepted = {}
    for key, value in kwargs.items():
        if has_varkw or key in parameters:
            accepted[key] = value
    accepted.pop("ignore_permissions", None)
    accepted.pop("flags", None)
    return fn(*args, **accepted)


def throw(message, exc=Exception):
    raise exc(message)


frappe.whitelist = whitelist
frappe.throw = throw
frappe.call = call


class _Cache(object):
    def get_value(self, *args, **kwargs):
        return None

    def delete_key(self, *args, **kwargs):
        return None


frappe.cache = lambda: _Cache()
frappe.errprint = lambda *args, **kwargs: None
frappe.log = lambda *args, **kwargs: None

_module("frappe.defaults")
_module("frappe.model")
_module("frappe.model.meta")
_module("frappe.model.utils")
_module("frappe.model.utils.link_count", flush_local_link_count=lambda: None)
_module("frappe.model.document", Document=type("Document", (object,), {}))
_module(
    "frappe.utils",
    now=lambda: "",
    getdate=lambda value=None: value,
    get_datetime=lambda value=None: value,
    cast_fieldtype=lambda *args, **kwargs: None,
    now_datetime=lambda: None,
    nowdate=lambda: None,
    flt=lambda value=0, *args, **kwargs: value,
    cint=lambda value=0, *args, **kwargs: int(value or 0),
    get_datetime_str=lambda value=None: value,
    sanitize_html=lambda value: value,
)
_module("frappe.utils.background_jobs", enqueue=lambda *args, **kwargs: None)
_module("erpnext")
_module("erpnext.accounts")
_module("erpnext.accounts.party", get_party_account=lambda *args, **kwargs: None)
_module("erpnext.stock")
_module("erpnext.stock.get_item_details", get_item_details=lambda *args, **kwargs: None)


def _load_real_database_sql():
    """Bind Frappe's real Database.sql when its source is available.

    The product does not pin a frappe version. README states ERPNext 12 and
    13. The implementation that decides this bug is Database.sql, which takes
    the query and returns rows without calling has_permission. That is true
    in version-13 commit ae360132 (database.py lines 88-192) and version-12
    commit 57e3c889. Tests run that method when the checkout is present and
    otherwise execute the same steps against sqlite: rewrite ifnull, run the
    statement, return column dicts, and do not consult permissions.
    """
    root = os.environ.get("FRAPPE_SOURCE", "/tmp/deps/frappe")
    path = os.path.join(root, "frappe", "database", "database.py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location("frappe.database.database", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["frappe.database.database"] = module
    spec.loader.exec_module(module)
    database = module.Database.__new__(module.Database)
    database.transaction_writes = 0
    database.auto_commit_on_many_writes = 0
    database._conn = None
    database._cursor = None
    return database


REAL_DATABASE = _load_real_database_sql()


class _CursorProxy(object):
    """SQLite cursor that accepts the %s placeholders Frappe sends to PyMySQL."""

    def __init__(self, connection):
        self.connection = connection
        self._cursor = connection.cursor()
        self.description = None

    def execute(self, query, values=None):
        query, values = _adapt_query(query, values if values is not None else ())
        if values is None:
            self._cursor.execute(query)
        else:
            self._cursor.execute(query, values)
        self.description = self._cursor.description
        return self._cursor

    def fetchall(self):
        return self._cursor.fetchall()

    def mogrify(self, query, values):
        return query, values


def _adapt_query(query, values):
    if isinstance(values, dict) and values:
        return re.sub(r"%\((\w+)\)s", r":\1", query), values
    if values not in ((), None, []):
        adapted = query.replace("%s", "?")
        if not isinstance(values, (tuple, list)):
            values = (values,)
        return adapted, tuple(values)
    return query, None


class Catalog(object):
    def __init__(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(
            """
            create table "tabItem Group" (
                name text primary key,
                is_group integer
            );
            create table "tabPOS Profile" (
                name text primary key,
                disabled integer
            );
            create table "tabPOS Profile User" (
                parent text,
                parenttype text,
                user text
            );
            create table "tabPOS Item Group" (
                parent text,
                parenttype text,
                item_group text
            );
            """
        )
        self.roles = {}

    def reset(self):
        self.connection.executescript(
            """
            delete from "tabItem Group";
            delete from "tabPOS Profile";
            delete from "tabPOS Profile User";
            delete from "tabPOS Item Group";
            """
        )
        self.roles = {}
        groups = [
            ("All Item Groups", 1),
            ("Beverages", 0),
            ("Restricted Chemicals", 0),
            ("Zeta Snacks", 0),
        ]
        self.connection.executemany(
            'insert into "tabItem Group" (name, is_group) values (?, ?)', groups
        )
        profiles = [
            ("Front Desk", 0),
            ("Closed Desk", 1),
            ("Open Floor", 0),
        ]
        self.connection.executemany(
            'insert into "tabPOS Profile" (name, disabled) values (?, ?)', profiles
        )
        users = [
            ("Front Desk", "POS Profile", "cashier@example.com"),
            ("Front Desk", "POS Profile", "manager@example.com"),
            ("Front Desk", "POS Profile", "employee@example.com"),
            ("Front Desk", "POS Profile", "customer@example.com"),
            ("Closed Desk", "POS Profile", "cashier@example.com"),
            ("Open Floor", "POS Profile", "opener@example.com"),
        ]
        self.connection.executemany(
            'insert into "tabPOS Profile User" (parent, parenttype, user) values (?, ?, ?)',
            users,
        )
        links = [
            ("Front Desk", "POS Profile", "Beverages"),
            ("Closed Desk", "POS Profile", "Restricted Chemicals"),
        ]
        self.connection.executemany(
            'insert into "tabPOS Item Group" (parent, parenttype, item_group) values (?, ?, ?)',
            links,
        )
        self.connection.commit()
        self.roles = {
            "cashier@example.com": ["Accounts User", "Sales User"],
            "opener@example.com": ["Accounts User", "Sales User"],
            "manager@example.com": ["Sales Manager"],
            "employee@example.com": ["Employee"],
            "customer@example.com": ["Customer"],
            "reader@example.com": ["Accounts User"],
        }

    def sql(self, query, values=(), as_dict=0, **kwargs):
        """Run SQL the way Database.sql does: no DocType permission check."""
        if re.search(r"ifnull\(", query, flags=re.IGNORECASE):
            query = re.sub(r"ifnull\(", "coalesce(", query, flags=re.IGNORECASE)

        if REAL_DATABASE is not None:
            REAL_DATABASE._conn = self.connection
            REAL_DATABASE._cursor = _CursorProxy(self.connection)
            REAL_DATABASE.transaction_writes = 0
            return REAL_DATABASE.sql(query, values, as_dict=as_dict)

        adapted, bound = _adapt_query(query, values)
        if bound is None:
            cursor = self.connection.execute(adapted)
        else:
            cursor = self.connection.execute(adapted, bound)
        if not as_dict:
            return cursor.fetchall()
        columns = [column[0] for column in cursor.description] if cursor.description else []
        return [_dict(zip(columns, row)) for row in cursor.fetchall()]


CATALOG = Catalog()


def _roles_for(user):
    if user == "Guest":
        return ["Guest"]
    if user == "Administrator":
        return ["Administrator"]
    # Frappe get_roles adds All and Guest for every authenticated user.
    return list(CATALOG.roles.get(user, [])) + ["All", "Guest"]


def _role_permissions(doctype, user):
    if user == "Administrator":
        return {"read": 1, "select": 1}
    granted = {}
    rows = DOCTYPE_PERMISSIONS.get(doctype, {})
    for role in _roles_for(user):
        for permtype, allowed in rows.get(role, {}).items():
            if allowed:
                granted[permtype] = 1
    return granted


def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
    """Role check from frappe.permissions.has_permission / get_role_permissions.

    Child tables return True. Administrator returns True. Otherwise the
    user's roles must include a permlevel-0 row for ``ptype``. Shared
    documents are not granted in this fixture.
    """
    user = user or frappe.session.user
    if not doctype and doc is not None:
        doctype = getattr(doc, "doctype", None)
    if doctype in CHILD_TABLES:
        return True
    if user == "Administrator":
        return True
    allowed = bool(_role_permissions(doctype, user).get(ptype))
    if throw and not allowed:
        frappe.throw("No permission for {0}".format(doctype), frappe.PermissionError)
    return allowed


def get_roles(user=None):
    return _roles_for(user or frappe.session.user)


def _identifier(name):
    if not re.match(r"^[A-Za-z0-9_]+$", name or ""):
        raise AssertionError("unexpected field name in test query: {0}".format(name))
    return name


def _condition(field, value):
    column = _identifier(field)
    if isinstance(value, (list, tuple)):
        operator = str(value[0]).lower()
        operand = value[1] if len(value) > 1 else None
        if operator == "in":
            operand = list(operand or [])
            if not operand:
                return "0", []
            marks = ", ".join(["?"] * len(operand))
            return "{0} in ({1})".format(column, marks), list(operand)
        if operator in ("=", "!=", "like", "<", ">", "<=", ">="):
            return "{0} {1} ?".format(column, operator), [operand]
        raise AssertionError("unsupported filter operator: {0}".format(operator))
    return "{0} = ?".format(column), [value]


def _filters_to_sql(filters):
    if not filters:
        return "", []
    if isinstance(filters, dict):
        filters = [[key, value] for key, value in filters.items()]
    clauses = []
    bound = []
    for entry in filters:
        if isinstance(entry, dict):
            clause, values = _filters_to_sql(entry)
            clauses.append(clause)
            bound.extend(values)
            continue
        if isinstance(entry, str):
            raise AssertionError("raw filter strings are not part of this fixture")
        field, value = entry[0], entry[1] if len(entry) == 2 else [entry[1], entry[2]]
        if len(entry) >= 3:
            value = [entry[1], entry[2]]
        clause, values = _condition(field, value)
        clauses.append(clause)
        bound.extend(values)
    return " and ".join(clauses), bound


def get_list(doctype, *args, **kwargs):
    """Permission-checked list.

    Mirrors DatabaseQuery.execute's first gate: without ignore_permissions,
    the caller needs select or read, and a miss raises PermissionError.
    Child tables skip that gate. Filters then limit the rows. This is the
    call a fix should use for Item Group. frappe.db.sql does not do this.
    """
    ignore_permissions = kwargs.get("ignore_permissions", False)
    user = kwargs.get("user") or frappe.session.user
    if not ignore_permissions and doctype not in CHILD_TABLES:
        if not has_permission(doctype, "select", user=user) and not has_permission(
            doctype, "read", user=user
        ):
            frappe.flags.error_message = "Insufficient Permission for {0}".format(doctype)
            raise frappe.PermissionError(doctype)

    fields = kwargs.get("fields")
    if fields is None and args:
        fields = args[0] if not isinstance(args[0], dict) else None
    filters = kwargs.get("filters")
    if filters is None and args:
        for arg in args:
            if isinstance(arg, (dict, list)):
                filters = arg
                break
    if not fields:
        fields = ["name"]
    if isinstance(fields, str):
        fields = [fields]
    columns = "*" if fields == ["*"] else ", ".join(_identifier(field) for field in fields)
    where, bound = _filters_to_sql(filters)
    query = "select {0} from \"tab{1}\"".format(columns, doctype)
    if where:
        query += " where " + where
    order_by = kwargs.get("order_by")
    if order_by:
        parts = order_by.split()
        column = _identifier(parts[0])
        direction = parts[1].upper() if len(parts) > 1 else "ASC"
        if direction not in ("ASC", "DESC"):
            raise AssertionError("unexpected order direction")
        query += " order by {0} {1}".format(column, direction)
    limit = kwargs.get("limit_page_length", kwargs.get("limit"))
    if limit:
        query += " limit {0}".format(int(limit))
    cursor = CATALOG.connection.execute(query, bound)
    names = [column[0] for column in cursor.description]
    return [_dict(zip(names, row)) for row in cursor.fetchall()]


def get_all(doctype, *args, **kwargs):
    """Frappe get_all ignores permissions."""
    kwargs["ignore_permissions"] = True
    kwargs.setdefault("limit_page_length", 0)
    return get_list(doctype, *args, **kwargs)


frappe.has_permission = has_permission
frappe.get_roles = get_roles
frappe.get_list = get_list
frappe.get_all = get_all
frappe.is_table = lambda doctype: doctype in CHILD_TABLES


class _DB(object):
    def sql(self, query, values=(), as_dict=0, **kwargs):
        return CATALOG.sql(query, values, as_dict=as_dict, **kwargs)

    def get_all(self, *args, **kwargs):
        return get_all(*args, **kwargs)

    def get_list(self, *args, **kwargs):
        return get_list(*args, **kwargs)


frappe.db = _DB()

import posawesome.posawesome.api.posapp as posapp  # noqa: E402


METHOD = "posawesome.posawesome.api.posapp.get_items_groups"
LEAVES = {"Beverages", "Restricted Chemicals", "Zeta Snacks"}


def invoke(user):
    """Dispatch one signed-in (or Guest) call the way handler.execute_cmd does.

    The HTTP entry is ``/api/method/<method>`` with no arguments. Frappe puts
    the method name in ``form_dict.cmd`` and passes the whole form dict into
    ``frappe.call``, which drops ``cmd`` because ``get_items_groups`` takes
    no parameters. There is no DocType permission check in that dispatch.
    """
    frappe.session = _dict(user=user)
    frappe.session["user"] = user
    frappe.local.form_dict = _dict(cmd=METHOD)
    frappe.form_dict = frappe.local.form_dict
    frappe.local.request = _dict(method="POST")
    frappe.flags.error_message = None

    cmd = METHOD
    # posawesome/hooks.py ships with override_whitelisted_methods commented out.
    method = posapp.get_items_groups
    if cmd != "posawesome.posawesome.api.posapp.get_items_groups":
        raise AssertionError("test dispatched a different method")
    is_whitelisted(method)
    is_valid_http_method(method)
    return frappe.call(method, **frappe.form_dict)


def names_from(user):
    try:
        result = invoke(user)
    except frappe.PermissionError:
        return set()
    if not result:
        return set()
    found = set()
    for row in result:
        if isinstance(row, str):
            found.add(row)
        elif isinstance(row, dict):
            found.add(row.get("name"))
        else:
            found.add(getattr(row, "name", None))
    found.discard(None)
    return found


class TestItemGroupListAuthorization(unittest.TestCase):
    def setUp(self):
        CATALOG.reset()
        frappe.session = _dict(user="Guest")

    def test_real_database_sql_does_not_check_permission_when_source_is_present(self):
        if REAL_DATABASE is None:
            self.skipTest("Frappe source checkout is not available")
        self.assertNotIn("has_permission", REAL_DATABASE.sql.__code__.co_names)
        rows = CATALOG.sql(
            """
            select name
            from `tabItem Group`
            where is_group = 0
            order by name
            LIMIT 0, 200
            """,
            as_dict=1,
        )
        self.assertEqual(
            [row["name"] for row in rows],
            ["Beverages", "Restricted Chemicals", "Zeta Snacks"],
        )

    def test_guest_is_rejected_before_the_query(self):
        # Guest is not the reported hole. The whitelist blocks Guest today.
        with self.assertRaises(frappe.PermissionError):
            invoke("Guest")

    def test_signed_in_user_without_item_group_permission_learns_no_names(self):
        # Employee has All and Guest added by get_roles, and neither role is
        # on Item Group. The user is also on the Front Desk profile, so a
        # fix that only checks profile membership still fails.
        self.assertNotIn("Restricted Chemicals", names_from("employee@example.com"))
        self.assertEqual(names_from("employee@example.com"), set())

    def test_page_role_without_item_group_permission_learns_no_names(self):
        # Sales Manager may open the POS page (posapp.json) but has no Item
        # Group read or select. Membership on Front Desk must not leak names.
        self.assertEqual(names_from("manager@example.com"), set())

    def test_user_with_read_but_no_pos_profile_learns_no_names(self):
        # Accounts User may read Item Group and POS Profile, and is not on a
        # register. This method must not dump the catalog for that account.
        self.assertTrue(has_permission("Item Group", "read", user="reader@example.com"))
        self.assertEqual(names_from("reader@example.com"), set())

    def test_cashier_receives_only_leaf_groups_on_enabled_profiles(self):
        # Front Desk lists Beverages. Closed Desk also lists Restricted
        # Chemicals but is disabled, so those names are not the caller's
        # active profile. Other leaves stay hidden.
        self.assertEqual(names_from("cashier@example.com"), {"Beverages"})

    def test_customer_select_permission_is_limited_to_the_profile(self):
        # Customer has select and not read. A permission-checked list allows
        # names, and the profile still limits which names.
        self.assertTrue(has_permission("Item Group", "select", user="customer@example.com"))
        self.assertFalse(has_permission("Item Group", "read", user="customer@example.com"))
        self.assertEqual(names_from("customer@example.com"), {"Beverages"})

    def test_unrestricted_profile_returns_readable_leaves_only(self):
        # Open Floor has no item group rows. The register UI calls this
        # method only in that case and shows every leaf the user may read.
        # Parent groups are not leaves.
        self.assertEqual(names_from("opener@example.com"), LEAVES)

    def test_client_cannot_pass_ignore_permissions(self):
        # frappe.call drops ignore_permissions before the method runs. A
        # caller who adds it to the form must still learn nothing.
        frappe.session = _dict(user="employee@example.com")
        frappe.session["user"] = "employee@example.com"
        frappe.local.form_dict = _dict(cmd=METHOD, ignore_permissions=True)
        frappe.form_dict = frappe.local.form_dict
        frappe.local.request = _dict(method="GET")
        method = posapp.get_items_groups
        is_whitelisted(method)
        is_valid_http_method(method)
        try:
            result = frappe.call(method, **frappe.form_dict)
        except frappe.PermissionError:
            result = None
        returned = set()
        for row in result or []:
            if isinstance(row, str):
                returned.add(row)
            elif isinstance(row, dict):
                returned.add(row.get("name"))
        self.assertEqual(returned, set())


if __name__ == "__main__":
    unittest.main()
