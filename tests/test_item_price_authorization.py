# -*- coding: utf-8 -*-
# These tests are the spec for the missing authorization on item price lookup.
# They fail while get_items and get_items_from_barcode return sellable items
# and caller-chosen price-list rates to a signed-in user who cannot read them.
# They pass once those methods refuse that caller and keep the price list on
# the POS Profile the caller is assigned to.
#
# Run from the repository root:
#   python -m unittest tests/test_item_price_authorization.py

from __future__ import unicode_literals

import importlib
import inspect
import json
import sqlite3
import sys
import types
import unittest
from collections import namedtuple


PROFILE_NAME = "Front Counter"
STANDARD_PRICE_LIST = "Standard Selling"
DEALER_PRICE_LIST = "Dealer"
CASHIER = "cashier@example.com"
LIMITED = "limited@example.com"
NO_PRICE = "cashier-no-price@example.com"
OUTSIDER = "outsider@example.com"

FOOD_RATE = 1500
ELECTRONICS_RATE = 8800
FOOD_DEALER_RATE = 111
ELECTRONICS_DEALER_RATE = 222

FOOD_NAME = "Public Food"
ELECTRONICS_NAME = "Public Electronics"
FOOD_DESCRIPTION = "Secret food sell sheet"
ELECTRONICS_DESCRIPTION = "Secret electronics sell sheet"
HIDDEN_NAMES = (
    "Disabled Food",
    "Fixed Asset Item",
    "Not For Sale",
)
CATALOG_MARKERS = (
    FOOD_NAME,
    ELECTRONICS_NAME,
    FOOD_DESCRIPTION,
    ELECTRONICS_DESCRIPTION,
) + HIDDEN_NAMES
REAL_RATES = (
    FOOD_RATE,
    ELECTRONICS_RATE,
    FOOD_DEALER_RATE,
    ELECTRONICS_DEALER_RATE,
)

# Link fields used when a permission-aware list applies user permissions.
# Item.item_group and Item Price.price_list are the ones this lookup exposes.
LINK_FIELDS = {
    "Item": (("item_group", "Item Group"), ("name", "Item")),
    "Item Price": (
        ("price_list", "Price List"),
        ("item_code", "Item"),
        ("name", "Item Price"),
    ),
    "Item Barcode": (("name", "Item Barcode"),),
    "POS Profile": (("name", "POS Profile"), ("selling_price_list", "Price List")),
    "POS Profile User": (("user", "User"), ("parent", "POS Profile"), ("name", "POS Profile User")),
    "POS Item Group": (("parent", "POS Profile"), ("name", "POS Item Group")),
}

CHILD_TABLES = {
    "POS Profile": (
        ("applicable_for_users", "POS Profile User"),
        ("item_groups", "POS Item Group"),
    ),
}


class AttrDict(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


class Session(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


class PermissionError(Exception):
    pass


class DoesNotExistError(Exception):
    pass


def _install_stubs():
    """Install the Frappe and ERPNext surfaces posapp imports.

    Query and whitelist behavior follows Frappe v13 at
    ae360132bced0827fdde13db1a7af37cda9ba177 (the version-13 commit on the
    same day as this app commit). The double does not grant the caller
    anything the real methods grant: raw SQL has no permission clause,
    get_all sets ignore_permissions, and get_list checks read/select and
    user permissions.
    """
    frappe_mod = types.ModuleType("frappe")
    frappe_mod.__path__ = []
    model_mod = types.ModuleType("frappe.model")
    model_mod.__path__ = []
    document_mod = types.ModuleType("frappe.model.document")
    utils_mod = types.ModuleType("frappe.utils")
    utils_mod.__path__ = []
    jobs_mod = types.ModuleType("frappe.utils.background_jobs")
    erpnext_mod = types.ModuleType("erpnext")
    erpnext_mod.__path__ = []
    accounts_mod = types.ModuleType("erpnext.accounts")
    accounts_mod.__path__ = []
    party_mod = types.ModuleType("erpnext.accounts.party")
    stock_mod = types.ModuleType("erpnext.stock")
    stock_mod.__path__ = []
    details_mod = types.ModuleType("erpnext.stock.get_item_details")

    class Document(object):
        pass

    document_mod.Document = Document
    jobs_mod.enqueue = lambda *args, **kwargs: None
    party_mod.get_party_account = lambda *args, **kwargs: None
    details_mod.get_item_details = lambda *args, **kwargs: None

    for name, module in (
        ("getdate", lambda *a, **k: None),
        ("now_datetime", lambda *a, **k: None),
        ("nowdate", lambda *a, **k: None),
        ("flt", lambda value=0, *a, **k: float(value or 0)),
        ("cint", lambda value=0, *a, **k: int(value or 0)),
        ("get_datetime_str", lambda *a, **k: ""),
    ):
        setattr(utils_mod, name, module)

    frappe_mod.model = model_mod
    frappe_mod.utils = utils_mod
    model_mod.document = document_mod
    utils_mod.background_jobs = jobs_mod
    erpnext_mod.accounts = accounts_mod
    accounts_mod.party = party_mod
    erpnext_mod.stock = stock_mod
    stock_mod.get_item_details = details_mod

    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.xss_safe_methods = []
    frappe_mod.allowed_http_methods_for_whitelisted_func = {}
    frappe_mod.PermissionError = PermissionError
    frappe_mod.DoesNotExistError = DoesNotExistError
    frappe_mod._ = lambda message, *args, **kwargs: message
    frappe_mod._dict = AttrDict
    frappe_mod.session = Session(user="Guest")
    frappe_mod.flags = AttrDict()
    frappe_mod.local = AttrDict()
    frappe_mod.form_dict = AttrDict()
    frappe_mod.response = AttrDict()

    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        # frappe/__init__.py whitelist: records the function and does not
        # check DocType permissions. allow_guest defaults to False.
        if not methods:
            methods = ["GET", "POST", "PUT", "DELETE"]

        def innerfn(fn):
            frappe_mod.whitelisted.append(fn)
            frappe_mod.allowed_http_methods_for_whitelisted_func[fn] = methods
            if allow_guest:
                frappe_mod.guest_methods.append(fn)
                if xss_safe:
                    frappe_mod.xss_safe_methods.append(fn)
            return fn

        return innerfn

    def throw(message, exc=Exception, title=None):
        raise exc(message)

    def get_attr(cmd):
        module_name, func_name = cmd.rsplit(".", 1)
        module = importlib.import_module(module_name)
        return getattr(module, func_name)

    def get_newargs(fn, kwargs):
        spec = inspect.getfullargspec(fn)
        newargs = {}
        for key in kwargs:
            if key in spec.args or spec.varkw:
                newargs[key] = kwargs[key]
        newargs.pop("ignore_permissions", None)
        newargs.pop("flags", None)
        return newargs

    def call(fn, *args, **kwargs):
        if isinstance(fn, str):
            fn = get_attr(fn)
        return fn(*args, **get_newargs(fn, kwargs))

    def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
        if user is None:
            user = frappe_mod.session["user"]
        perms = frappe_mod.role_permissions.get(user, {}).get(doctype, {})
        allowed = bool(perms.get(ptype))
        if throw and not allowed:
            raise PermissionError(doctype)
        return allowed

    def get_hooks(hook=None, default=None):
        # This app leaves override_whitelisted_methods commented out.
        import posawesome.hooks as app_hooks

        if hook is None:
            return {}
        return getattr(app_hooks, hook, {} if default is None else default)

    def get_request_header(name, default=None):
        headers = getattr(frappe_mod.local, "request_headers", {}) or {}
        return headers.get(name, default)

    frappe_mod.whitelist = whitelist
    frappe_mod.throw = throw
    frappe_mod.get_attr = get_attr
    frappe_mod.call = call
    frappe_mod.has_permission = has_permission
    frappe_mod.get_hooks = get_hooks
    frappe_mod.get_request_header = get_request_header
    frappe_mod.role_permissions = {}
    frappe_mod.user_permissions = {}
    frappe_mod.db = None

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.model"] = model_mod
    sys.modules["frappe.model.document"] = document_mod
    sys.modules["frappe.utils"] = utils_mod
    sys.modules["frappe.utils.background_jobs"] = jobs_mod
    sys.modules["erpnext"] = erpnext_mod
    sys.modules["erpnext.accounts"] = accounts_mod
    sys.modules["erpnext.accounts.party"] = party_mod
    sys.modules["erpnext.stock"] = stock_mod
    sys.modules["erpnext.stock.get_item_details"] = details_mod
    return frappe_mod


frappe = _install_stubs()


class Catalog(object):
    """In-memory site data and the two query paths Frappe actually has."""

    def __init__(self):
        self.tables = {}
        self.queries = []
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self._create_item_table()

    def add(self, doctype, row):
        self.tables.setdefault(doctype, []).append(dict(row))
        if doctype == "Item":
            self._insert_item(row)

    def _create_item_table(self):
        self.conn.execute(
            """
            CREATE TABLE `tabItem` (
                name TEXT,
                item_name TEXT,
                description TEXT,
                stock_uom TEXT,
                image TEXT,
                is_stock_item INTEGER,
                has_variants INTEGER,
                variant_of TEXT,
                item_group TEXT,
                idx INTEGER,
                has_batch_no INTEGER,
                has_serial_no INTEGER,
                disabled INTEGER,
                is_sales_item INTEGER,
                is_fixed_asset INTEGER
            )
            """
        )

    def _insert_item(self, row):
        columns = (
            "name",
            "item_name",
            "description",
            "stock_uom",
            "image",
            "is_stock_item",
            "has_variants",
            "variant_of",
            "item_group",
            "idx",
            "has_batch_no",
            "has_serial_no",
            "disabled",
            "is_sales_item",
            "is_fixed_asset",
        )
        self.conn.execute(
            "INSERT INTO `tabItem` ({0}) VALUES ({1})".format(
                ", ".join(columns), ", ".join(["?"] * len(columns))
            ),
            tuple(row.get(column) for column in columns),
        )
        self.conn.commit()

    def sql(self, query, values=(), as_dict=0, **kwargs):
        # frappe.db.sql executes the statement it is given. It does not append
        # a permission predicate. The real method is Database.sql.
        self.queries.append(query)
        cursor = self.conn.execute(query, values or [])
        rows = cursor.fetchall()
        if as_dict:
            return [AttrDict(dict(row)) for row in rows]
        return [tuple(row) for row in rows]

    def get_value(self, doctype, filters=None, fieldname="name", ignore=None, as_dict=False, **kwargs):
        # frappe.db.get_value reads the table without a permission check.
        if isinstance(filters, str):
            filters = {"name": filters}
        rows = _explicit_matches(self.tables.get(doctype, []), filters or {})
        if not rows:
            return None
        row = rows[0]
        if fieldname == "*":
            return AttrDict(row) if as_dict else tuple(row.values())
        if isinstance(fieldname, (list, tuple)):
            if as_dict:
                return AttrDict({field: row.get(field) for field in fieldname})
            values = tuple(row.get(field) for field in fieldname)
            return values[0] if len(values) == 1 else values
        return row.get(fieldname)

    def exists(self, doctype, name=None, cache=False):
        if isinstance(doctype, str):
            return self.get_value(doctype, name, "name")
        return None

    def get_all(self, *args, **kwargs):
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return self.get_list(*args, **kwargs)

    def get_list(self, doctype, *args, **kwargs):
        return self._execute(doctype, None, *args, **kwargs)

    def _execute(self, doctype, query=None, fields=None, filters=None, or_filters=None,
                 docstatus=None, group_by=None, order_by=None, limit_start=False,
                 limit_page_length=None, as_list=False, with_childnames=False, debug=False,
                 ignore_permissions=False, user=None, **rest):
        # Same argument swap as DatabaseQuery.execute, then the permission gate.
        if isinstance(fields, dict) or (
            isinstance(fields, list) and fields and isinstance(fields[0], list)
        ):
            filters, fields = fields, filters
        elif (
            fields
            and isinstance(filters, list)
            and len(filters) > 1
            and isinstance(filters[0], str)
        ):
            filters, fields = fields, filters

        if user is None:
            user = frappe.session["user"]
        if not ignore_permissions and not frappe.has_permission(
            doctype, "select", user=user
        ) and not frappe.has_permission(doctype, "read", user=user):
            raise frappe.PermissionError(doctype)

        rows = _explicit_matches(self.tables.get(doctype, []), filters or {})
        if not ignore_permissions:
            rows = _apply_user_permissions(doctype, rows, user)
        projected = [_project(row, fields) for row in rows]
        if as_list:
            return [list(row.values()) for row in projected]
        return projected


def _explicit_matches(rows, filters):
    if isinstance(filters, dict):
        clauses = list(filters.items())
    elif isinstance(filters, list):
        clauses = []
        for clause in filters:
            if isinstance(clause, dict):
                clauses.extend(clause.items())
            elif isinstance(clause, (list, tuple)):
                if len(clause) == 4:
                    clauses.append((clause[1], (clause[2], clause[3])))
                elif len(clause) == 3:
                    clauses.append((clause[0], (clause[1], clause[2])))
                else:
                    raise AssertionError("unsupported filter {0}".format(clause))
            else:
                raise AssertionError("unsupported filter {0}".format(clause))
    else:
        clauses = []

    matched = []
    for row in rows:
        if all(_clause_matches(row, field, expected) for field, expected in clauses):
            matched.append(row)
    return matched


def _clause_matches(row, field, expected):
    value = row.get(field)
    if isinstance(expected, (list, tuple)) and expected and isinstance(expected[0], str):
        operator = expected[0].lower()
        operand = expected[1] if len(expected) > 1 else None
        if operator == "in":
            return value in operand
        if operator == "not in":
            return value not in operand
        if operator == "=":
            return value == operand
        if operator == "!=":
            return value != operand
        if operator == "like":
            return operand.strip("%") in (value or "")
    return value == expected


def _apply_user_permissions(doctype, rows, user):
    # DatabaseQuery.build_match_conditions adds user permissions only when
    # ignore_permissions is false and the role can read. Empty link values
    # stay visible unless strict user permissions are on. This site leaves
    # that setting off, matching the default in add_user_permissions.
    permissions = frappe.user_permissions.get(user, {})
    for fieldname, link_doctype in LINK_FIELDS.get(doctype, ()):
        allowed = []
        for permission in permissions.get(link_doctype, ()):
            applicable = permission.get("applicable_for")
            if not applicable or applicable == doctype:
                allowed.append(permission.get("doc"))
        if not allowed:
            continue
        kept = []
        for row in rows:
            current = row.get(fieldname)
            if current in (None, "") or current in allowed:
                kept.append(row)
        rows = kept
    return rows


def _project(row, fields):
    if not fields or fields == "*" or fields == ["*"]:
        return AttrDict(row)
    projected = AttrDict()
    for field in fields:
        if isinstance(field, str) and " as " in field.lower():
            source, alias = field.lower().split(" as ", 1)
            # Preserve the original alias spelling from the right-hand side.
            alias_name = field.split(" as ")[-1].split(" AS ")[-1].strip()
            projected[alias_name] = row.get(source.strip())
            if projected[alias_name] is None:
                projected[alias_name] = row.get(field.split(" as ")[0].split(" AS ")[0].strip())
        else:
            projected[field] = row.get(field)
    return projected


CATALOG = Catalog()
frappe.db = CATALOG
frappe.get_all = CATALOG.get_all
frappe.get_list = CATALOG.get_list
frappe.db.get_all = CATALOG.get_all
frappe.db.get_list = CATALOG.get_list


def get_doc(doctype, name=None, **kwargs):
    # Document.load_from_db reads through db.get_value and does not call
    # check_permission. Child tables are attached by parent.
    row = frappe.db.get_value(doctype, name, "*", as_dict=True)
    if not row:
        frappe.throw("{0} {1} not found".format(doctype, name), frappe.DoesNotExistError)
    document = AttrDict(row)
    document.doctype = doctype
    for fieldname, child_doctype in CHILD_TABLES.get(doctype, ()):
        children = [
            AttrDict(child)
            for child in CATALOG.tables.get(child_doctype, [])
            if child.get("parent") == name
        ]
        document[fieldname] = children
    return document


frappe.get_doc = get_doc


def _seed():
    items = (
        dict(name="ITEM-FOOD", item_name=FOOD_NAME, description=FOOD_DESCRIPTION,
             stock_uom="Nos", image="", is_stock_item=1, has_variants=0, variant_of=None,
             item_group="Food", idx=1, has_batch_no=0, has_serial_no=0,
             disabled=0, is_sales_item=1, is_fixed_asset=0),
        dict(name="ITEM-ELEC", item_name=ELECTRONICS_NAME, description=ELECTRONICS_DESCRIPTION,
             stock_uom="Nos", image="", is_stock_item=1, has_variants=0, variant_of=None,
             item_group="Electronics", idx=2, has_batch_no=0, has_serial_no=0,
             disabled=0, is_sales_item=1, is_fixed_asset=0),
        dict(name="ITEM-OFF", item_name="Disabled Food", description="disabled",
             stock_uom="Nos", image="", is_stock_item=1, has_variants=0, variant_of=None,
             item_group="Food", idx=3, has_batch_no=0, has_serial_no=0,
             disabled=1, is_sales_item=1, is_fixed_asset=0),
        dict(name="ITEM-ASSET", item_name="Fixed Asset Item", description="asset",
             stock_uom="Nos", image="", is_stock_item=0, has_variants=0, variant_of=None,
             item_group="Food", idx=4, has_batch_no=0, has_serial_no=0,
             disabled=0, is_sales_item=1, is_fixed_asset=1),
        dict(name="ITEM-NOSALE", item_name="Not For Sale", description="internal",
             stock_uom="Nos", image="", is_stock_item=1, has_variants=0, variant_of=None,
             item_group="Food", idx=5, has_batch_no=0, has_serial_no=0,
             disabled=0, is_sales_item=0, is_fixed_asset=0),
    )
    for item in items:
        CATALOG.add("Item", item)

    prices = (
        ("ITEM-FOOD", STANDARD_PRICE_LIST, FOOD_RATE),
        ("ITEM-FOOD", DEALER_PRICE_LIST, FOOD_DEALER_RATE),
        ("ITEM-ELEC", STANDARD_PRICE_LIST, ELECTRONICS_RATE),
        ("ITEM-ELEC", DEALER_PRICE_LIST, ELECTRONICS_DEALER_RATE),
        ("ITEM-OFF", STANDARD_PRICE_LIST, 99),
        ("ITEM-ASSET", STANDARD_PRICE_LIST, 1000),
        ("ITEM-NOSALE", STANDARD_PRICE_LIST, 7),
    )
    for item_code, price_list, rate in prices:
        CATALOG.add("Item Price", {
            "name": "{0}-{1}".format(item_code, price_list),
            "item_code": item_code,
            "price_list": price_list,
            "price_list_rate": rate,
            "currency": "USD",
        })

    for item_code, barcode in (("ITEM-FOOD", "FOODBC"), ("ITEM-ELEC", "ELECBC")):
        CATALOG.add("Item Barcode", {
            "name": barcode,
            "parent": item_code,
            "parenttype": "Item",
            "parentfield": "barcodes",
            "barcode": barcode,
            "posa_uom": "Nos",
        })

    CATALOG.add("POS Profile", {
        "name": PROFILE_NAME,
        "company": "Wind Power LLC",
        "selling_price_list": STANDARD_PRICE_LIST,
        "currency": "USD",
        "warehouse": "Stores",
    })
    for user, row_name in (
        (CASHIER, "PPU-cashier"),
        (LIMITED, "PPU-limited"),
        (NO_PRICE, "PPU-no-price"),
    ):
        CATALOG.add("POS Profile User", {
            "name": row_name,
            "parent": PROFILE_NAME,
            "parenttype": "POS Profile",
            "parentfield": "applicable_for_users",
            "user": user,
            "default": 1,
        })

    read_doctypes = (
        "Item",
        "Item Price",
        "Item Barcode",
        "POS Profile",
        "POS Profile User",
    )
    full_read = {doctype: {"read": True, "select": True} for doctype in read_doctypes}
    no_price = dict(full_read)
    no_price["Item Price"] = {"read": False, "select": False}
    frappe.role_permissions[CASHIER] = full_read
    frappe.role_permissions[LIMITED] = full_read
    frappe.role_permissions[NO_PRICE] = no_price
    frappe.role_permissions[OUTSIDER] = {}
    frappe.role_permissions["Guest"] = {}

    price_list_permission = [{"doc": STANDARD_PRICE_LIST, "applicable_for": None}]
    frappe.user_permissions[CASHIER] = {"Price List": price_list_permission}
    frappe.user_permissions[NO_PRICE] = {"Price List": price_list_permission}
    frappe.user_permissions[LIMITED] = {
        "Price List": price_list_permission,
        "Item Group": [{"doc": "Food", "applicable_for": None}],
    }


_seed()

import posawesome.posawesome.api.posapp as posapp  # noqa: E402


def _is_whitelisted(method):
    # frappe/handler.py is_whitelisted: Guest only if allow_guest, otherwise
    # any other session user may call a whitelisted function. No DocType check.
    if frappe.session["user"] == "Guest":
        if method not in frappe.guest_methods:
            frappe.throw("Not permitted", frappe.PermissionError)
    elif method not in frappe.whitelisted:
        frappe.throw("Not permitted", frappe.PermissionError)


def _is_valid_http_method(method):
    http_method = frappe.local.request.method
    if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
        frappe.throw("Not permitted", frappe.PermissionError)


def _run_server_script_api(method):
    # No Server Script rows ship with this app, so the _api map is empty and
    # the method is not replaced.
    return None


def _execute_cmd(cmd):
    overrides = frappe.get_hooks("override_whitelisted_methods", {}) or {}
    for hook in overrides.get(cmd, []):
        cmd = hook
        break
    if _run_server_script_api(cmd):
        return None
    method = frappe.get_attr(cmd)
    _is_whitelisted(method)
    _is_valid_http_method(method)
    return frappe.call(method, **frappe.form_dict)


def call_whitelisted(method, user, args, http_method="GET"):
    """Drive /api/method the way Frappe v13 does for a session cookie.

    validate_auth returns immediately when the request has no Authorization
    header. The session user was already set by LoginManager. GET is allowed
    on @frappe.whitelist() and is not subject to the CSRF check.
    """
    frappe.session["user"] = user
    frappe.local.request_headers = {}
    frappe.local.request = namedtuple("Request", ["method", "path"])(
        http_method, "/api/method/" + method
    )
    frappe.local.form_dict = AttrDict(args)
    frappe.local.form_dict["cmd"] = method
    frappe.form_dict = frappe.local.form_dict
    if frappe.get_request_header("Authorization") is not None:
        raise AssertionError("this reproduction does not send an Authorization header")
    return _execute_cmd(method)


def _numbers(value, found):
    if isinstance(value, dict):
        for child in value.values():
            _numbers(child, found)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _numbers(child, found)
    elif isinstance(value, bool):
        return
    elif isinstance(value, (int, float)):
        found.append(value)


def _leaked_markers(result, markers):
    text = json.dumps(result, default=str)
    return [marker for marker in markers if marker in text]


def _leaked_rates(result, rates):
    found = []
    _numbers(result, found)
    return [rate for rate in rates if rate in found]


class TestItemPriceLookupAuthorization(unittest.TestCase):
    def assert_catalog_withheld(self, result, markers=CATALOG_MARKERS, rates=REAL_RATES):
        leaked_markers = _leaked_markers(result, markers)
        leaked_rates = _leaked_rates(result, rates)
        self.assertFalse(
            leaked_markers or leaked_rates,
            "catalog leaked markers={0} rates={1} result={2}".format(
                leaked_markers, leaked_rates, result
            ),
        )

    def call_or_withheld(self, method, user, args, markers=CATALOG_MARKERS, rates=REAL_RATES):
        try:
            result = call_whitelisted(method, user, args)
        except frappe.PermissionError:
            return None
        self.assert_catalog_withheld(result, markers, rates)
        return result

    def test_guest_is_rejected_before_the_query(self):
        with self.assertRaises(frappe.PermissionError):
            call_whitelisted(
                "posawesome.posawesome.api.posapp.get_items",
                "Guest",
                {"pos_profile": json.dumps({"selling_price_list": STANDARD_PRICE_LIST})},
            )

    def test_signed_in_user_without_item_permission_does_not_receive_catalog(self):
        # Attack path: omit item groups and name a selling price list.
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items",
            OUTSIDER,
            {"pos_profile": json.dumps({"selling_price_list": STANDARD_PRICE_LIST})},
        )

    def test_outsider_naming_a_real_profile_does_not_receive_that_profile_catalog(self):
        profile = {
            "name": PROFILE_NAME,
            "selling_price_list": STANDARD_PRICE_LIST,
            "currency": "USD",
            "warehouse": "Stores",
        }
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items",
            OUTSIDER,
            {"pos_profile": json.dumps(profile)},
        )

    def test_item_group_user_permission_is_enforced_when_groups_are_omitted(self):
        result = self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items",
            LIMITED,
            {
                "pos_profile": json.dumps(
                    {"name": PROFILE_NAME, "selling_price_list": STANDARD_PRICE_LIST}
                )
            },
            markers=(ELECTRONICS_NAME, ELECTRONICS_DESCRIPTION),
            rates=(ELECTRONICS_RATE, ELECTRONICS_DEALER_RATE),
        )
        if result:
            self.assertTrue(
                any(row.get("item_name") == FOOD_NAME for row in result),
                "assigned cashier limited to Food lost the permitted item: {0}".format(result),
            )

    def test_caller_cannot_collect_a_price_list_outside_the_assigned_profile(self):
        # The cashier may read Standard Selling only. The request names Dealer.
        # A check that the user is assigned, followed by the client price list,
        # still fails this test.
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items",
            CASHIER,
            {
                "pos_profile": json.dumps(
                    {"name": PROFILE_NAME, "selling_price_list": DEALER_PRICE_LIST}
                )
            },
            markers=(),
            rates=(FOOD_DEALER_RATE, ELECTRONICS_DEALER_RATE),
        )

    def test_item_price_permission_is_not_bypassed_for_an_assigned_cashier(self):
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items",
            NO_PRICE,
            {
                "pos_profile": json.dumps(
                    {"name": PROFILE_NAME, "selling_price_list": STANDARD_PRICE_LIST}
                )
            },
            markers=(),
            rates=REAL_RATES,
        )

    def test_assigned_cashier_receives_the_profile_price_list(self):
        result = call_whitelisted(
            "posawesome.posawesome.api.posapp.get_items",
            CASHIER,
            {
                "pos_profile": json.dumps(
                    {
                        "name": PROFILE_NAME,
                        "selling_price_list": STANDARD_PRICE_LIST,
                        "currency": "USD",
                    }
                )
            },
        )
        names = [row.get("item_name") for row in result]
        rates = []
        _numbers(result, rates)
        self.assertIn(FOOD_NAME, names)
        self.assertIn(ELECTRONICS_NAME, names)
        self.assertIn(FOOD_RATE, rates)
        self.assertIn(ELECTRONICS_RATE, rates)
        self.assertNotIn(FOOD_DEALER_RATE, rates)
        self.assertNotIn(ELECTRONICS_DEALER_RATE, rates)
        for hidden in HIDDEN_NAMES:
            self.assertNotIn(hidden, names)

    def test_barcode_lookup_denies_user_without_item_permission(self):
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items_from_barcode",
            OUTSIDER,
            {
                "selling_price_list": STANDARD_PRICE_LIST,
                "currency": "USD",
                "barcode": "ELECBC",
            },
        )

    def test_barcode_lookup_does_not_follow_a_caller_chosen_price_list(self):
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items_from_barcode",
            CASHIER,
            {
                "selling_price_list": DEALER_PRICE_LIST,
                "currency": "USD",
                "barcode": "ELECBC",
            },
            markers=(),
            rates=(ELECTRONICS_DEALER_RATE, FOOD_DEALER_RATE),
        )

    def test_barcode_lookup_respects_item_price_permission(self):
        self.call_or_withheld(
            "posawesome.posawesome.api.posapp.get_items_from_barcode",
            NO_PRICE,
            {
                "selling_price_list": STANDARD_PRICE_LIST,
                "currency": "USD",
                "barcode": "FOODBC",
            },
            markers=(),
            rates=REAL_RATES,
        )


if __name__ == "__main__":
    unittest.main()
