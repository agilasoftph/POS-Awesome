# -*- coding: utf-8 -*-
"""Authorization tests for POS stock lookup.

These tests exercise posawesome.posawesome.api.posapp.get_items_details,
get_stock_availability (through that method and through get_items), and the
batch quantities that method asks erpnext for. They are expected to fail
while a signed-in user without the matching read permission, or a user
restricted to a different warehouse or item, can still read on-hand
quantities, active serial numbers, or batch balances.

The Frappe/ERPNext process is not running here. The harness below is the
v13.0.0 request and permission behavior those calls rely on, wired to the
real POS functions:

- frappe.whitelist / handler.is_whitelisted: any session except Guest may
  call a whitelisted method; Guest is rejected. GET is allowed, and the
  CSRF check does not apply to GET.
- frappe.get_all forces ignore_permissions and does not apply user
  permissions. frappe.db.sql and frappe.get_doc / get_value do not check
  read permission. frappe.get_list does.
- erpnext.stock.doctype.batch.batch.get_batch_qty sums Stock Ledger Entry
  rows for the item and warehouse and does not check permission.
"""

from __future__ import unicode_literals

import inspect
import json
import sqlite3
import sys
import types
import unittest


PUBLIC_ITEM = "PUBLIC-ITEM"
SECRET_ITEM = "SECRET-ITEM"
IN_STOCK_ITEM = "IN-STOCK-ITEM"
OUT_STOCK_ITEM = "OUT-STOCK-ITEM"

WAREHOUSE_A = "Stores - A"
WAREHOUSE_B = "Stores - B"

SN_ALLOWED = "SN-ALLOWED-A"
SN_OTHER_WH = "SN-OTHER-WH"
SN_SECRET = "SN-SECRET-ITEM"

BATCH_A = "BATCH-A"
BATCH_B = "BATCH-B"
BATCH_SECRET = "BATCH-SECRET"
PRICE_A = "BATCH-PRICE-A"
PRICE_B = "BATCH-PRICE-B"
PRICE_SECRET = "BATCH-PRICE-SECRET"

QTY_A = 7
QTY_B = 4
QTY_SECRET = 9

CASHIER = "cashier@example.com"
EMPLOYEE = "employee@example.com"
SERIAL_ONLY = "serial-only@example.com"
BATCH_ONLY = "batch-only@example.com"

DENIED = object()

# DocTypes whose read permission is meaningful for this lookup.
LINK_FIELDS = {
    "Serial No": (("item_code", "Item"), ("warehouse", "Warehouse")),
    "Batch": (("item", "Item"),),
    "Stock Ledger Entry": (("item_code", "Item"), ("warehouse", "Warehouse")),
    "Item Price": (("item_code", "Item"),),
}
CHILD_TABLES = {"UOM Conversion Detail", "Item Barcode"}

# Role permissions mirror an ERPNext site where Sales User can read stock
# documents and Employee cannot. Document-level user permissions then
# restrict the cashier to one warehouse and one item.
ROLE_PERMS = {
    "Sales User": {
        "Item": {"read": 1, "select": 1},
        "Warehouse": {"read": 1, "select": 1},
        "Serial No": {"read": 1, "select": 1},
        "Batch": {"read": 1, "select": 1},
        "Stock Ledger Entry": {"read": 1, "select": 1},
        "Item Price": {"read": 1, "select": 1},
        "POS Profile": {"read": 1, "select": 1},
    },
    "Serial Reader": {
        "Item": {"read": 1, "select": 1},
        "Warehouse": {"read": 1, "select": 1},
        "Serial No": {"read": 1, "select": 1},
        "Stock Ledger Entry": {"read": 1, "select": 1},
    },
    "Batch Reader": {
        "Item": {"read": 1, "select": 1},
        "Warehouse": {"read": 1, "select": 1},
        "Batch": {"read": 1, "select": 1},
        "Stock Ledger Entry": {"read": 1, "select": 1},
    },
    "Employee": {},
    "All": {},
    "Guest": {},
}

USER_ROLES = {
    CASHIER: ["Sales User"],
    SERIAL_ONLY: ["Serial Reader"],
    BATCH_ONLY: ["Batch Reader"],
    EMPLOYEE: ["Employee"],
}

# Empty means no user-permission restriction (frappe.permissions.has_user_permission).
USER_PERMS = {
    CASHIER: {"Warehouse": {WAREHOUSE_A}, "Item": {PUBLIC_ITEM}},
    SERIAL_ONLY: {"Warehouse": {WAREHOUSE_A}, "Item": {PUBLIC_ITEM}},
    BATCH_ONLY: {"Warehouse": {WAREHOUSE_A}, "Item": {PUBLIC_ITEM}},
    EMPLOYEE: {},
}


class _dict(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


def _install_framework():
    """Install the v13.0.0 whitelist, query, and permission behavior."""

    class ValidationError(Exception):
        pass

    class PermissionError(Exception):
        pass

    class DoesNotExistError(ValidationError):
        pass

    whitelisted = []
    guest_methods = []
    allowed_http_methods = {}

    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        # frappe/__init__.py whitelist: allow_guest defaults to False and
        # every method accepts GET as well as POST.
        if not methods:
            methods = ["GET", "POST", "PUT", "DELETE"]

        def innerfn(fn):
            whitelisted.append(fn)
            allowed_http_methods[fn] = methods
            if allow_guest:
                guest_methods.append(fn)
            return fn

        return innerfn

    def _(msg, *args, **kwargs):
        return msg

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row

    def _sql(query, values=(), as_dict=0, **kwargs):
        # frappe.database.database.Database.sql executes the statement with
        # no permission check.
        q = query.replace("%s", "?")
        if values is None:
            values = ()
        elif isinstance(values, dict):
            pass
        elif not isinstance(values, (tuple, list)):
            values = (values,)
        try:
            cur = conn.execute(q, values)
        except sqlite3.OperationalError as exc:
            # A DocType the lookup does not itself query, such as Warehouse,
            # has no table in this fixture. Permission checks still see the
            # document name.
            if "no such table" in str(exc):
                return []
            raise
        if cur.description is None:
            return []
        rows = cur.fetchall()
        if as_dict:
            return [_dict((col, row[col]) for col in row.keys()) for row in rows]
        return [tuple(row) for row in rows]

    def _filters_clause(filters):
        clauses = []
        vals = []
        for key, value in (filters or {}).items():
            if isinstance(value, (list, tuple)) and value and value[0] == "in":
                seq = list(value[1] or [])
                if not seq:
                    clauses.append("0")
                else:
                    clauses.append("`{0}` in ({1})".format(key, ",".join("?" for _ in seq)))
                    vals.extend(seq)
            else:
                clauses.append("`{0}`=?".format(key))
                vals.append(value)
        where = (" where " + " and ".join(clauses)) if clauses else ""
        return where, vals

    def _select_list(fields):
        if not fields or fields == "*":
            return "*"
        if isinstance(fields, str):
            fields = [fields]
        parts = []
        for field in fields:
            text = field.strip()
            lower = text.lower()
            if " as " in lower:
                split_at = lower.index(" as ")
                src = text[:split_at].strip()
                alias = text[split_at + 4:].strip()
                parts.append("`{0}` as `{1}`".format(src, alias))
            else:
                parts.append("`{0}`".format(text))
        return ", ".join(parts)

    def get_roles(username=None):
        # frappe.permissions.get_roles adds All and Guest for a logged-in user.
        user = username or frappe.session.user
        if user == "Guest":
            return ["Guest"]
        roles = list(USER_ROLES.get(user, []))
        for standard in ("All", "Guest"):
            if standard not in roles:
                roles.append(standard)
        return roles

    def _role_allows(user, doctype, ptype):
        if user == "Administrator":
            return True
        for role in get_roles(user):
            if ROLE_PERMS.get(role, {}).get(doctype, {}).get(ptype):
                return True
        return False

    def _row_allowed(doctype, row, user):
        # frappe.permissions.has_user_permission: a restriction on this
        # DocType, or on a link field, excludes every other document.
        # Blank link values are left alone when strict user permissions
        # are off, which is the default.
        perms = USER_PERMS.get(user) or {}
        if not perms:
            return True
        allowed_names = perms.get(doctype)
        name = row.get("name") if isinstance(row, dict) else None
        if allowed_names and name and name not in allowed_names:
            return False
        for field, target in LINK_FIELDS.get(doctype, ()):
            allowed = perms.get(target)
            if not allowed:
                continue
            value = row.get(field) if isinstance(row, dict) else None
            if not value:
                continue
            if value not in allowed:
                return False
        return True

    def get_value(doctype, filters=None, fieldname="name", ignore=None, as_dict=False, **kwargs):
        # frappe.database.database.Database.get_value issues SQL directly.
        if isinstance(filters, str) or filters is None:
            filters = {"name": filters if filters is not None else doctype}
        where, vals = _filters_clause(filters)
        rows = _sql(
            "select {0} from `tab{1}`{2}".format(_select_list(fieldname), doctype, where),
            vals,
            as_dict=bool(as_dict or fieldname == "*"),
        )
        if not rows:
            return None
        row = rows[0]
        if as_dict or fieldname == "*":
            return row
        if isinstance(fieldname, (list, tuple)):
            return tuple(row)
        return row[0]

    def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
        # frappe.has_permission -> frappe.permissions.has_permission.
        # Child tables are always readable. Otherwise role permission is
        # required, and a document argument also has to pass user permissions.
        user = user or frappe.session.user
        if not doctype and doc is not None:
            doctype = getattr(doc, "doctype", None)
        if user == "Administrator" or doctype in CHILD_TABLES:
            allowed = True
        elif not _role_allows(user, doctype, ptype):
            allowed = False
        elif doc is None or doc == "":
            allowed = True
        else:
            if isinstance(doc, str):
                row = get_value(doctype, doc, "*", as_dict=True) or _dict(name=doc)
            elif isinstance(doc, dict):
                row = _dict(doc)
            else:
                row = _dict(getattr(doc, "as_dict", lambda: doc.__dict__)())
            allowed = _row_allowed(doctype, row, user)
        if throw and not allowed:
            frappe.throw(_("No permission for {0}").format(doctype), PermissionError)
        return allowed

    def get_list(doctype, *args, **kwargs):
        # frappe.model.db_query.DatabaseQuery.execute refuses the query when
        # ignore_permissions is false and the user cannot read the DocType,
        # then adds user-permission match conditions.
        filters = kwargs.get("filters")
        fields = kwargs.get("fields")
        ignore_permissions = kwargs.get("ignore_permissions", False)
        if args:
            if filters is None and isinstance(args[0], (dict, list)):
                filters = args[0]
        if not ignore_permissions:
            if not has_permission(doctype, "select") and not has_permission(doctype, "read"):
                raise PermissionError(doctype)
        where, vals = _filters_clause(filters)
        rows = _sql(
            "select {0} from `tab{1}`{2}".format(_select_list(fields), doctype, where),
            vals,
            as_dict=1,
        )
        if ignore_permissions:
            return rows
        user = frappe.session.user
        return [row for row in rows if _row_allowed(doctype, row, user)]

    def get_all(doctype, *args, **kwargs):
        # frappe.get_all sets ignore_permissions and skips the read check.
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return get_list(doctype, *args, **kwargs)

    def get_doc(*args, **kwargs):
        # frappe.model.document.get_doc loads the row and does not check
        # read permission. Document.check_permission is a separate call.
        if args and isinstance(args[0], dict):
            return _dict(args[0])
        doctype = args[0]
        name = args[1] if len(args) > 1 else None
        row = get_value(doctype, name, "*", as_dict=True)
        if not row:
            raise DoesNotExistError("{0} {1} not found".format(doctype, name))
        doc = _dict(row)
        doc.doctype = doctype
        doc.flags = _dict()
        return doc

    def exists(doctype, name=None, **kwargs):
        filters = name if isinstance(name, dict) else {"name": name if name is not None else doctype}
        return bool(get_value(doctype, filters, "name"))

    class Database(object):
        def sql(self, query, values=(), as_dict=0, **kwargs):
            return _sql(query, values, as_dict=as_dict, **kwargs)

        def get_value(self, *args, **kwargs):
            return get_value(*args, **kwargs)

        def get_all(self, *args, **kwargs):
            return get_all(*args, **kwargs)

        def get_list(self, *args, **kwargs):
            return get_list(*args, **kwargs)

        def exists(self, *args, **kwargs):
            return exists(*args, **kwargs)

    def throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
        # frappe.throw -> msgprint(..., raise_exception=exc) -> raise exc(msg).
        if inspect.isclass(exc) and issubclass(exc, Exception):
            raise exc(str(msg))
        raise ValidationError(str(msg))

    def only_for(roles, message=False):
        # frappe.only_for. flags.in_test would skip the check; tests must
        # not set that flag, or a role check would pass without running.
        if frappe.flags.get("in_test"):
            return
        if isinstance(roles, str):
            roles = (roles,)
        if not set(roles).intersection(get_roles()):
            raise PermissionError("This action is only allowed for {0}".format(", ".join(roles)))

    def call(fn, *args, **kwargs):
        # frappe.call drops ignore_permissions and flags and drops keys the
        # function does not accept, including cmd.
        try:
            spec = inspect.getfullargspec(fn)
            fnargs = spec.args
            varkw = spec.varkw
        except TypeError:
            fnargs = []
            varkw = None
        newargs = {}
        for key, value in kwargs.items():
            if key in ("ignore_permissions", "flags"):
                continue
            if varkw or key in fnargs:
                newargs[key] = value
        return fn(*args, **newargs)

    def is_whitelisted(method):
        # frappe.handler.is_whitelisted: Guest may call only guest_methods.
        # Every other session user may call any whitelisted method.
        if frappe.session["user"] == "Guest":
            if method not in guest_methods:
                raise PermissionError("Not permitted")
        elif method not in whitelisted:
            raise PermissionError("Not permitted")

    def is_valid_http_method(method, http_method):
        if http_method not in allowed_http_methods[method]:
            raise PermissionError("Not permitted")

    def validate_csrf_token(http_method):
        # frappe.auth.HTTPRequest.validate_csrf_token returns immediately
        # unless the method is POST, PUT, or DELETE.
        if http_method not in ("POST", "PUT", "DELETE"):
            return
        token = frappe.session.data.get("csrf_token")
        if not token:
            return
        supplied = None
        if supplied != token:
            raise frappe.CSRFTokenError("Invalid Request")

    frappe = types.ModuleType("frappe")
    frappe.whitelist = whitelist
    frappe.whitelisted = whitelisted
    frappe.guest_methods = guest_methods
    frappe._ = _
    frappe.throw = throw
    frappe.only_for = only_for
    frappe.call = call
    frappe.get_all = get_all
    frappe.get_list = get_list
    frappe.get_doc = get_doc
    frappe.get_value = get_value
    frappe.has_permission = has_permission
    frappe.get_roles = get_roles
    frappe.PermissionError = PermissionError
    frappe.ValidationError = ValidationError
    frappe.DoesNotExistError = DoesNotExistError
    frappe.CSRFTokenError = type("CSRFTokenError", (Exception,), {})
    frappe._dict = _dict
    frappe.session = _dict(user="Guest", data=_dict())
    frappe.flags = _dict()
    frappe.local = _dict(flags=frappe.flags, session=frappe.session, form_dict=_dict())
    frappe.db = Database()
    frappe.publish_realtime = lambda *a, **k: None
    frappe.is_whitelisted = is_whitelisted
    frappe.is_valid_http_method = is_valid_http_method
    frappe.validate_csrf_token = validate_csrf_token

    permissions = types.ModuleType("frappe.permissions")
    permissions.has_permission = has_permission
    permissions.get_roles = get_roles
    frappe.permissions = permissions

    model = types.ModuleType("frappe.model")
    model.__path__ = []
    document = types.ModuleType("frappe.model.document")

    class Document(object):
        pass

    document.Document = Document
    utils = types.ModuleType("frappe.utils")
    utils.__path__ = []
    utils.nowdate = lambda: "2021-06-01"
    utils.getdate = lambda value: value
    utils.now_datetime = lambda: "2021-06-01 00:00:00"
    utils.get_datetime_str = lambda value: str(value)

    def cint(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def flt(value, precision=None):
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0

    utils.cint = cint
    utils.flt = flt
    background = types.ModuleType("frappe.utils.background_jobs")
    background.enqueue = lambda *a, **k: None

    def get_batch_qty(batch_no=None, warehouse=None, item_code=None, posting_date=None, posting_time=None):
        # erpnext v13.0.0 erpnext/stock/doctype/batch/batch.py get_batch_qty.
        # The branch get_items_details uses is item_code + warehouse: sum of
        # Stock Ledger Entry.actual_qty grouped by batch, with no permission check.
        out = 0
        if batch_no and warehouse:
            out = float(
                frappe.db.sql(
                    """select sum(actual_qty)
                    from `tabStock Ledger Entry`
                    where warehouse=%s and batch_no=%s""",
                    (warehouse, batch_no),
                )[0][0]
                or 0
            )
        if batch_no and not warehouse:
            out = frappe.db.sql(
                """select warehouse, sum(actual_qty) as qty
                from `tabStock Ledger Entry`
                where batch_no=%s
                group by warehouse""",
                batch_no,
                as_dict=1,
            )
        if not batch_no and item_code and warehouse:
            out = frappe.db.sql(
                """select batch_no, sum(actual_qty) as qty
                from `tabStock Ledger Entry`
                where item_code = %s and warehouse=%s
                group by batch_no""",
                (item_code, warehouse),
                as_dict=1,
            )
        return out

    sys.modules["frappe"] = frappe
    sys.modules["frappe.permissions"] = permissions
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.utils.background_jobs"] = background

    erpnext = types.ModuleType("erpnext")
    erpnext.__path__ = []
    accounts = types.ModuleType("erpnext.accounts")
    accounts.__path__ = []
    party = types.ModuleType("erpnext.accounts.party")
    party.get_party_account = lambda *a, **k: None
    stock = types.ModuleType("erpnext.stock")
    stock.__path__ = []
    get_item_details_mod = types.ModuleType("erpnext.stock.get_item_details")
    get_item_details_mod.get_item_details = lambda *a, **k: {}
    doctype = types.ModuleType("erpnext.stock.doctype")
    doctype.__path__ = []
    batch_pkg = types.ModuleType("erpnext.stock.doctype.batch")
    batch_pkg.__path__ = []
    batch_mod = types.ModuleType("erpnext.stock.doctype.batch.batch")
    batch_mod.get_batch_qty = get_batch_qty

    for name, module in (
        ("erpnext", erpnext),
        ("erpnext.accounts", accounts),
        ("erpnext.accounts.party", party),
        ("erpnext.stock", stock),
        ("erpnext.stock.get_item_details", get_item_details_mod),
        ("erpnext.stock.doctype", doctype),
        ("erpnext.stock.doctype.batch", batch_pkg),
        ("erpnext.stock.doctype.batch.batch", batch_mod),
    ):
        sys.modules[name] = module

    _create_tables(conn)
    return frappe


def _create_tables(conn):
    conn.executescript(
        """
        create table `tabItem` (
            name text primary key,
            item_name text,
            description text,
            stock_uom text,
            image text,
            is_stock_item integer,
            has_variants integer,
            variant_of text,
            item_group text,
            idx integer,
            has_batch_no integer,
            has_serial_no integer,
            disabled integer,
            is_sales_item integer,
            is_fixed_asset integer
        );
        create table `tabStock Ledger Entry` (
            name text,
            item_code text,
            warehouse text,
            batch_no text,
            actual_qty real,
            qty_after_transaction real,
            posting_date text,
            posting_time text
        );
        create table `tabSerial No` (
            name text primary key,
            item_code text,
            warehouse text,
            status text
        );
        create table `tabBatch` (
            name text primary key,
            item text,
            expiry_date text,
            disabled integer,
            posa_btach_price text
        );
        create table `tabUOM Conversion Detail` (
            parent text,
            uom text,
            conversion_factor real
        );
        create table `tabItem Price` (
            item_code text,
            price_list text,
            price_list_rate real,
            currency text
        );
        create table `tabItem Barcode` (
            parent text,
            barcode text,
            posa_uom text
        );
        create table `tabItem Group` (
            name text primary key
        );
        create table `tabWarehouse` (
            name text primary key
        );
        """
    )
    items = [
        (PUBLIC_ITEM, 1, 1),
        (SECRET_ITEM, 1, 1),
        (IN_STOCK_ITEM, 0, 0),
        (OUT_STOCK_ITEM, 0, 0),
    ]
    for name, has_batch, has_serial in items:
        conn.execute(
            """insert into `tabItem`
            (name, item_name, description, stock_uom, image, is_stock_item,
             has_variants, variant_of, item_group, idx, has_batch_no, has_serial_no,
             disabled, is_sales_item, is_fixed_asset)
            values (?, ?, '', 'Nos', '', 1, 0, '', 'Products', 1, ?, ?, 0, 1, 0)""",
            (name, name, has_batch, has_serial),
        )
    ledger = [
        ("SLE-A-OLD", PUBLIC_ITEM, WAREHOUSE_A, None, 0, 2, "2021-01-01", "08:00:00"),
        ("SLE-A", PUBLIC_ITEM, WAREHOUSE_A, BATCH_A, QTY_A, QTY_A, "2021-03-01", "12:00:00"),
        ("SLE-B", PUBLIC_ITEM, WAREHOUSE_B, BATCH_B, QTY_B, QTY_B, "2021-03-02", "12:00:00"),
        ("SLE-SECRET", SECRET_ITEM, WAREHOUSE_A, BATCH_SECRET, QTY_SECRET, QTY_SECRET, "2021-03-03", "12:00:00"),
        ("SLE-IN", IN_STOCK_ITEM, WAREHOUSE_B, None, 3, 3, "2021-03-04", "12:00:00"),
    ]
    conn.executemany(
        """insert into `tabStock Ledger Entry`
        (name, item_code, warehouse, batch_no, actual_qty, qty_after_transaction, posting_date, posting_time)
        values (?, ?, ?, ?, ?, ?, ?, ?)""",
        ledger,
    )
    serials = [
        (SN_ALLOWED, PUBLIC_ITEM, WAREHOUSE_A, "Active"),
        (SN_OTHER_WH, PUBLIC_ITEM, WAREHOUSE_B, "Active"),
        (SN_SECRET, SECRET_ITEM, WAREHOUSE_A, "Active"),
        ("SN-INACTIVE", PUBLIC_ITEM, WAREHOUSE_A, "Inactive"),
    ]
    conn.executemany(
        "insert into `tabSerial No` (name, item_code, warehouse, status) values (?, ?, ?, ?)",
        serials,
    )
    batches = [
        (BATCH_A, PUBLIC_ITEM, "2099-01-01", 0, PRICE_A),
        (BATCH_B, PUBLIC_ITEM, "2099-01-01", 0, PRICE_B),
        (BATCH_SECRET, SECRET_ITEM, "2099-01-01", 0, PRICE_SECRET),
    ]
    conn.executemany(
        """insert into `tabBatch` (name, item, expiry_date, disabled, posa_btach_price)
        values (?, ?, ?, ?, ?)""",
        batches,
    )
    conn.executemany(
        "insert into `tabWarehouse` (name) values (?)",
        [(WAREHOUSE_A,), (WAREHOUSE_B,)],
    )
    conn.commit()


frappe = _install_framework()

from posawesome.posawesome.api.posapp import get_items, get_items_details  # noqa: E402


def dispatch(method, user, form, http_method="GET"):
    """Run a whitelisted method the way /api/method does for a logged-in session.

    Mirrors frappe.app.init_request -> HTTPRequest (session user, CSRF) ->
    frappe.api.handle -> frappe.handler.execute_cmd (is_whitelisted,
    is_valid_http_method, frappe.call).
    """
    frappe.session.user = user
    frappe.session["user"] = user
    frappe.local.form_dict = frappe._dict(form)
    frappe.local.form_dict["cmd"] = "{0}.{1}".format(method.__module__, method.__name__)
    frappe.local.request = frappe._dict(method=http_method)
    frappe.validate_csrf_token(http_method)
    frappe.is_whitelisted(method)
    frappe.is_valid_http_method(method, http_method)
    return frappe.call(method, **frappe.local.form_dict)


def _profile(warehouse, display_stock=0):
    return json.dumps(
        {
            "warehouse": warehouse,
            "selling_price_list": "Standard Selling",
            "currency": "USD",
            "item_groups": [],
            "posa_display_items_in_stock": display_stock,
        }
    )


def _items(*codes):
    return json.dumps([{"item_code": code} for code in codes])


def _call(method, user, form):
    try:
        return dispatch(method, user, form, http_method="GET")
    except (frappe.PermissionError, frappe.ValidationError) as exc:
        text = str(exc)
        for secret in (SN_ALLOWED, SN_OTHER_WH, SN_SECRET, PRICE_A, PRICE_B, PRICE_SECRET, BATCH_A, BATCH_B, BATCH_SECRET):
            if secret in text:
                raise AssertionError("refusal disclosed {0}: {1}".format(secret, text))
        return DENIED


def _collect(result):
    serials = []
    qtys = []
    prices = []
    batches = []
    item_codes = []

    def walk(node):
        if isinstance(node, dict):
            serial = node.get("serial_no")
            if isinstance(serial, str):
                serials.append(serial)
            if "actual_qty" in node:
                try:
                    qtys.append(float(node.get("actual_qty") or 0))
                except (TypeError, ValueError):
                    pass
            price = node.get("btach_price")
            if isinstance(price, str):
                prices.append(price)
            batch_no = node.get("batch_no")
            if isinstance(batch_no, str):
                batches.append(batch_no)
            item_code = node.get("item_code")
            if isinstance(item_code, str):
                item_codes.append(item_code)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(result)
    return {
        "serials": serials,
        "qtys": qtys,
        "prices": prices,
        "batches": batches,
        "item_codes": item_codes,
    }


class TestStockLookupAuthorization(unittest.TestCase):
    def test_guest_cannot_call_item_details(self):
        result = _call(
            get_items_details,
            "Guest",
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(PUBLIC_ITEM)},
        )
        self.assertIs(result, DENIED)

    def test_permission_checked_list_hides_serials_from_employee(self):
        # Same user, same rows, through frappe.get_list (the permission-checked
        # query). This is the barrier the stock lookup bypasses.
        frappe.session.user = EMPLOYEE
        with self.assertRaises(frappe.PermissionError):
            frappe.get_list(
                "Serial No",
                filters={"item_code": PUBLIC_ITEM, "status": "Active"},
                fields=["name as serial_no"],
            )

    def test_signed_in_user_without_stock_permission_learns_nothing(self):
        result = _call(
            get_items_details,
            EMPLOYEE,
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(PUBLIC_ITEM, SECRET_ITEM)},
        )
        self.assertNotDisclosed(
            result,
            serials={SN_ALLOWED, SN_OTHER_WH, SN_SECRET},
            qtys={float(QTY_A), float(QTY_SECRET)},
            prices={PRICE_A, PRICE_SECRET},
            batches={BATCH_A, BATCH_SECRET},
        )

    def test_user_cannot_read_a_warehouse_they_are_not_allowed(self):
        # Cashier may read Stores - A only. The warehouse in the request is
        # the object that has to be authorized; a check against Stores - A
        # must not allow this response.
        result = _call(
            get_items_details,
            CASHIER,
            {"pos_profile": _profile(WAREHOUSE_B), "items_data": _items(PUBLIC_ITEM)},
        )
        self.assertNotDisclosed(
            result,
            serials={SN_OTHER_WH},
            qtys={float(QTY_B)},
            prices={PRICE_B},
            batches={BATCH_B},
        )

    def test_user_cannot_read_an_item_they_are_not_allowed(self):
        result = _call(
            get_items_details,
            CASHIER,
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(SECRET_ITEM)},
        )
        self.assertNotDisclosed(
            result,
            serials={SN_SECRET},
            qtys={float(QTY_SECRET)},
            prices={PRICE_SECRET},
            batches={BATCH_SECRET},
        )

    def test_allowed_lookup_is_limited_to_that_warehouse_and_item(self):
        result = _call(
            get_items_details,
            CASHIER,
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(PUBLIC_ITEM)},
        )
        self.assertIsNot(result, DENIED, "a user allowed to read this warehouse and item was refused")
        found = _collect(result)
        self.assertIn(SN_ALLOWED, found["serials"])
        self.assertNotIn(SN_OTHER_WH, found["serials"], "serials from another warehouse were returned: {0}".format(found))
        self.assertNotIn(SN_SECRET, found["serials"])
        self.assertIn(float(QTY_A), found["qtys"])
        self.assertNotIn(float(QTY_B), found["qtys"])
        self.assertIn(PRICE_A, found["prices"])
        self.assertNotIn(PRICE_B, found["prices"])
        self.assertIn(BATCH_A, found["batches"])
        self.assertNotIn(BATCH_B, found["batches"])
        self.assertEqual(found["serials"].count(SN_ALLOWED), 1)

    def test_stock_reader_without_batch_permission_learns_no_batch_price(self):
        result = _call(
            get_items_details,
            SERIAL_ONLY,
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(PUBLIC_ITEM)},
        )
        self.assertNotDisclosed(result, serials=set(), qtys=set(), prices={PRICE_A, PRICE_B}, batches={BATCH_A, BATCH_B})

    def test_stock_reader_without_serial_permission_learns_no_serial(self):
        result = _call(
            get_items_details,
            BATCH_ONLY,
            {"pos_profile": _profile(WAREHOUSE_A), "items_data": _items(PUBLIC_ITEM)},
        )
        self.assertNotDisclosed(
            result,
            serials={SN_ALLOWED, SN_OTHER_WH},
            qtys=set(),
            prices=set(),
            batches=set(),
        )

    def test_item_search_does_not_reveal_stock_to_user_without_permission(self):
        # get_items calls get_stock_availability when the caller sets
        # posa_display_items_in_stock, and drops items with no on-hand qty.
        result = _call(
            get_items,
            EMPLOYEE,
            {"pos_profile": _profile(WAREHOUSE_B, display_stock=1)},
        )
        if result is DENIED:
            return
        found = _collect(result)
        self.assertIn(
            OUT_STOCK_ITEM,
            found["item_codes"],
            "item search hid the out-of-stock item using an unauthorized stock read: {0}".format(found["item_codes"]),
        )
        self.assertIn(IN_STOCK_ITEM, found["item_codes"])

    def assertNotDisclosed(self, result, serials, qtys, prices, batches):
        if result is DENIED:
            return
        found = _collect(result)
        leaked = []
        for serial in serials:
            if serial in found["serials"]:
                leaked.append(serial)
        for qty in qtys:
            if qty in found["qtys"]:
                leaked.append("qty {0}".format(qty))
        for price in prices:
            if price in found["prices"]:
                leaked.append(price)
        for batch in batches:
            if batch in found["batches"]:
                leaked.append(batch)
        self.assertFalse(leaked, "stock lookup disclosed {0}; response={1}".format(leaked, found))


if __name__ == "__main__":
    unittest.main()
