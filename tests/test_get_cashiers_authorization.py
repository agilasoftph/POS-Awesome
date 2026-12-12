# -*- coding: utf-8 -*-
# Authorization tests for the cashier lookup.
#
# These tests fail while get_cashiers returns POS Profile User.user values
# to a signed-in caller who cannot read that parent POS Profile. They pass
# once the method refuses that disclosure.
#
# The Frappe stand-in below follows the v12.18.0 and v13.0.2 code that this
# app declares support for (README: ERPNext 12 and 13). It is not a full
# framework: it implements the steps between the whitelisted call and the
# rows returned to the caller.

from __future__ import unicode_literals

import inspect
import json
import sys
import types
import unittest


FRONT_CASHIER = "front.cashier@example.com"
BACK_CASHIER = "back.cashier@example.com"
OUTSIDER = "outsider@example.com"
VIEWER = "viewer@example.com"
ACCOUNTS_USER = "accounts@example.com"
FRONT_PROFILE = "Front Desk"
BACK_PROFILE = "Back Office"


def _install_frappe_standin():
    """Install the subset of Frappe v13.0.2 (and the same v12 rules) used here.

    get_all forces ignore_permissions and, when limit_page_length is omitted,
    sets it to 0, which DatabaseQuery treats as no limit
    (frappe/__init__.py get_all; frappe/model/db_query.py execute and add_limit).
    Child tables make has_permission return True, and DatabaseQuery does not
    call check_parent_permission. That check lives on frappe.client.get_list
    (frappe/client.py) and is not on this path.
    """
    frappe = types.ModuleType("frappe")
    frappe.__path__ = []
    model = types.ModuleType("frappe.model")
    model.__path__ = []
    document_module = types.ModuleType("frappe.model.document")
    utils = types.ModuleType("frappe.utils")
    share = types.ModuleType("frappe.share")
    db_query = types.ModuleType("frappe.model.db_query")
    database = types.ModuleType("frappe.database")
    database.__path__ = []
    db = types.ModuleType("frappe.database.database")

    erpnext = types.ModuleType("erpnext")
    erpnext.__path__ = []
    controllers = types.ModuleType("erpnext.controllers")
    controllers.__path__ = []
    taxes = types.ModuleType("erpnext.controllers.taxes_and_totals")

    class _Dict(dict):
        def __getattr__(self, name):
            try:
                return self[name]
            except KeyError:
                raise AttributeError(name)

        def __setattr__(self, name, value):
            self[name] = value

    class ValidationError(Exception):
        pass

    class PermissionError(ValidationError):
        pass

    class DoesNotExistError(ValidationError):
        pass

    class Session(object):
        def __init__(self):
            self.user = "Guest"

    frappe._dict = _Dict
    frappe.ValidationError = ValidationError
    frappe.PermissionError = PermissionError
    frappe.DoesNotExistError = DoesNotExistError
    frappe.session = Session()
    frappe.whitelisted = []
    frappe.guest_methods = []
    frappe.flags = _Dict(rollback_on_exception=False, mute_messages=False)
    frappe.local = _Dict(role_permissions={})

    # DocPerm rows from erpnext v13.0.0 / v12.18.0 pos_profile.json.
    # POS Profile User is a child table with an empty permissions list
    # (pos_profile_user.json, istable 1).
    permissions_by_doctype = {
        "POS Profile": [
            {"role": "Accounts Manager", "permlevel": 0, "read": 1, "write": 1,
             "create": 1, "delete": 1},
            {"role": "Accounts User", "permlevel": 0, "read": 1, "write": 0,
             "create": 0, "delete": 0},
        ],
        "POS Profile User": [],
        "User": [
            {"role": "System Manager", "permlevel": 0, "read": 1, "write": 1},
        ],
    }
    istable = {"POS Profile User": 1}
    # One DocField links the child table to its parent, as check_parent_permission
    # requires (frappe/model/db_query.py).
    docfields = [
        {"parent": "POS Profile", "fieldname": "applicable_for_users",
         "options": "POS Profile User"},
    ]
    assigned_roles = {
        "Administrator": ["Administrator", "System Manager", "Accounts Manager"],
        OUTSIDER: ["Sales User"],
        VIEWER: ["Sales User"],
        ACCOUNTS_USER: ["Accounts User"],
    }
    # Document shares. Viewer may read only Front Desk.
    shares = {
        ("POS Profile", VIEWER): {FRONT_PROFILE: {"read": 1}},
    }
    profiles = {
        FRONT_PROFILE: {
            "name": FRONT_PROFILE,
            "doctype": "POS Profile",
            "owner": "Administrator",
            "company": "Example Co",
        },
        BACK_PROFILE: {
            "name": BACK_PROFILE,
            "doctype": "POS Profile",
            "owner": "Administrator",
            "company": "Example Co",
        },
    }
    child_rows = [
        {"name": "ppu-front", "doctype": "POS Profile User", "parent": FRONT_PROFILE,
         "parenttype": "POS Profile", "parentfield": "applicable_for_users",
         "user": FRONT_CASHIER},
        {"name": "ppu-back", "doctype": "POS Profile User", "parent": BACK_PROFILE,
         "parenttype": "POS Profile", "parentfield": "applicable_for_users",
         "user": BACK_CASHIER},
    ]
    tables = {"POS Profile": list(profiles.values()), "POS Profile User": child_rows}

    def _(message, *args, **kwargs):
        return message

    def cint(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    def parse_json(value):
        if isinstance(value, str):
            return json.loads(value)
        return value

    def throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
        # frappe.throw -> msgprint, which raises when raise_exception is a class.
        if inspect.isclass(exc) and issubclass(exc, Exception):
            raise exc(msg)
        raise ValidationError(msg)

    def whitelist(allow_guest=False, xss_safe=False, methods=None):
        def inner(fn):
            frappe.whitelisted.append(fn)
            if allow_guest:
                frappe.guest_methods.append(fn)
            return fn
        return inner

    def get_roles(user=None, with_standard=True):
        # frappe/permissions.py get_roles: Guest stays Guest; others gain All and Guest.
        if not user:
            user = frappe.session.user
        if user == "Guest":
            roles = ["Guest"]
        elif user == "Administrator":
            roles = list(assigned_roles["Administrator"]) + ["All", "Guest"]
        else:
            roles = list(assigned_roles.get(user, [])) + ["All", "Guest"]
        if not with_standard:
            roles = [role for role in roles if role not in ("All", "Guest", "Administrator")]
        return roles

    def is_table(doctype):
        return bool(istable.get(doctype))

    def get_shared(doctype, user, rights=None):
        rights = rights or ["read"]
        owned = shares.get((doctype, user), {})
        return [name for name, granted in owned.items()
                if any(granted.get(right) for right in rights)]

    def get_role_permissions(meta, user=None):
        if not user:
            user = frappe.session.user
        if user == "Administrator":
            return {"read": 1, "write": 1, "create": 1, "delete": 1, "select": 1, "if_owner": {}}
        roles = set(get_roles(user))
        applicable = [perm for perm in meta.permissions
                      if perm["role"] in roles and cint(perm.get("permlevel")) == 0]
        perms = {"if_owner": {}}
        for ptype in ("read", "write", "create", "delete", "select"):
            perms[ptype] = 1 if any(perm.get(ptype) for perm in applicable) else 0
        return perms

    class Meta(object):
        def __init__(self, name):
            self.name = name
            self.istable = 1 if is_table(name) else 0
            self.issingle = 0
            self.permissions = permissions_by_doctype.get(name, [])

        def get_table_fields(self):
            if self.name != "POS Profile":
                return []
            field = _Dict(fieldname="applicable_for_users", options="POS Profile User")
            return [field]

    class Document(dict):
        def __init__(self, *args, **kwargs):
            super(Document, self).__init__()
            self.flags = frappe._dict()
            self.doctype = None
            self.name = None
            if args and isinstance(args[0], str):
                self.doctype = args[0]
                if len(args) > 1 and not isinstance(args[1], dict):
                    self.name = args[1]
                self._load()
            elif args and isinstance(args[0], dict):
                self.update(args[0])
                self.doctype = args[0].get("doctype")
                self.name = args[0].get("name")

        def _load(self):
            # Document.load_from_db reads the row and child tables and does not
            # check read permission (frappe/model/document.py load_from_db).
            row = None
            for candidate in tables.get(self.doctype, []):
                if candidate.get("name") == self.name:
                    row = candidate
                    break
            if row is None:
                throw("{0} {1} not found".format(self.doctype, self.name), DoesNotExistError)
            self.update(row)
            self.doctype = row.get("doctype")
            self.name = row.get("name")
            for df in self.meta.get_table_fields():
                children = []
                for child in tables.get(df.options, []):
                    if (child.get("parent") == self.name
                            and child.get("parenttype") == self.doctype
                            and child.get("parentfield") == df.fieldname):
                        children.append(_Dict(child))
                self[df.fieldname] = children

        @property
        def meta(self):
            return Meta(self.doctype)

        def get(self, key, default=None):
            return super(Document, self).get(key, default)

        def has_permission(self, permtype="read", verbose=False):
            if self.flags.get("ignore_permissions"):
                return True
            return has_permission(self.doctype, permtype, self, verbose=verbose)

        def check_permission(self, permtype="read", permlevel=None):
            if not self.has_permission(permtype):
                raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

    def get_meta(doctype):
        return Meta(doctype)

    def get_doc(*args, **kwargs):
        return Document(*args, **kwargs)

    def has_user_permission(doc, user=None):
        # No User Permission rows are configured, so the check allows the doc
        # (frappe/permissions.py has_user_permission).
        return True

    def get_doc_permissions(doc, user=None, ptype=None):
        if not user:
            user = frappe.session.user
        if is_table(doc.get("doctype")):
            return {"read": 1, "write": 1}
        permissions = dict(get_role_permissions(get_meta(doc.get("doctype")), user=user))
        if not has_user_permission(doc, user):
            return {}
        return permissions

    def has_permission(doctype, ptype="read", doc=None, verbose=False, user=None,
                       raise_exception=True):
        # frappe/permissions.py has_permission, including the table short-circuit
        # and the "any shared document" doctype-level grant.
        if not user:
            user = frappe.session.user
        if not doc and hasattr(doctype, "doctype"):
            doc = doctype
            doctype = doc.doctype
        if is_table(doctype):
            return True
        if user == "Administrator":
            return True
        meta = get_meta(doctype)
        if doc:
            if isinstance(doc, str):
                doc = get_doc(doctype, doc)
            perm = get_doc_permissions(doc, user=user, ptype=ptype).get(ptype)
            docname = doc.get("name") if not isinstance(doc, str) else doc
        else:
            perm = get_role_permissions(meta, user=user).get(ptype)
            docname = None
        if not perm:
            shared = get_shared(doctype, user, ["read" if ptype in ("email", "print") else ptype])
            if docname:
                if docname in shared and (ptype in ("read", "write", "share") or meta.permissions):
                    return True
            elif shared:
                return True
            return False
        return True

    def check_parent_permission(parent, child_doctype):
        # frappe/model/db_query.py. Parent here is a DocType name, not a document.
        # frappe.get_all does not call this.
        if parent:
            linked = any(field["parent"] == parent and field["options"] == child_doctype
                         for field in docfields)
            if child_doctype and not linked:
                raise PermissionError
            if has_permission(parent):
                return
        raise PermissionError

    def _normalize_filters(filters):
        # DatabaseQuery.execute uses `filters or []`, then parse_args json-loads
        # strings and expands dicts (frappe/model/db_query.py).
        if not filters:
            return []
        if isinstance(filters, str):
            filters = json.loads(filters)
        if isinstance(filters, dict):
            normalized = []
            for key, value in filters.items():
                if isinstance(value, (list, tuple)):
                    normalized.append((key, value[0], value[1]))
                else:
                    normalized.append((key, "=", value))
            return normalized
        if isinstance(filters, (list, tuple)):
            normalized = []
            for item in filters:
                if isinstance(item, (list, tuple)) and len(item) == 4:
                    normalized.append((item[1], item[2], item[3]))
                elif isinstance(item, (list, tuple)) and len(item) == 3:
                    normalized.append((item[0], item[1], item[2]))
                elif isinstance(item, (list, tuple)) and len(item) == 2:
                    normalized.append((item[0], "=", item[1]))
            return normalized
        raise ValueError("unsupported filters")

    def _matches(row, clause):
        field, operator, expected = clause
        actual = row.get(field)
        operator = (operator or "=").lower()
        if operator == "=":
            return actual == expected
        if operator == "in":
            return actual in list(expected)
        if operator == "like":
            pattern = str(expected).replace("%", "")
            return pattern in str(actual or "")
        if operator == "!=":
            return actual != expected
        raise ValueError("unsupported operator")

    def get_list(doctype, *args, **kwargs):
        kwargs.setdefault("ignore_permissions", False)
        return _query(doctype, **kwargs)

    def get_all(doctype, *args, **kwargs):
        # frappe/__init__.py get_all
        kwargs["ignore_permissions"] = True
        if "limit_page_length" not in kwargs:
            kwargs["limit_page_length"] = 0
        return get_list(doctype, *args, **kwargs)

    def _query(doctype, fields=None, filters=None, ignore_permissions=False,
               limit_page_length=None, **kwargs):
        if not ignore_permissions and not has_permission(doctype, "select") \
                and not has_permission(doctype, "read"):
            raise PermissionError(doctype)
        # ignore_permissions skips match conditions. For a child table the
        # istable branch in build_match_conditions also skips the read denial
        # (frappe/model/db_query.py), so parent POS Profile permission is not applied.
        clauses = _normalize_filters(filters)
        rows = []
        for row in tables.get(doctype, []):
            if all(_matches(row, clause) for clause in clauses):
                rows.append(dict(row))
        limit = cint(limit_page_length) if limit_page_length else None
        if limit:
            rows = rows[:limit]
        if not fields:
            fields = ["name"]
        if isinstance(fields, str):
            fields = [fields]
        return [{field: row.get(field) for field in fields} for row in rows]

    def get_value(doctype, name, fieldname, **kwargs):
        if doctype == "POS Profile" and fieldname == "company":
            profile = profiles.get(name)
            return profile.get("company") if profile else None
        return None

    def exists(doctype, filters=None, **kwargs):
        if doctype == "DocField" and isinstance(filters, dict):
            return any(
                field.get("parent") == filters.get("parent")
                and field.get("options") == filters.get("options")
                for field in docfields
            )
        return False

    def call(fn, *args, **kwargs):
        if isinstance(fn, str):
            fn = get_attr(fn)
        accepted = inspect.getfullargspec(fn)
        newargs = {}
        for key, value in kwargs.items():
            if key in accepted.args or accepted.varkw:
                newargs[key] = value
        # Caller-supplied permission bypass flags are dropped
        # (frappe/__init__.py get_newargs).
        newargs.pop("ignore_permissions", None)
        newargs.pop("flags", None)
        return fn(*args, **newargs)

    def get_attr(method_string):
        module_name, method_name = method_string.rsplit(".", 1)
        module = __import__(module_name, fromlist=[method_name])
        return getattr(module, method_name)

    def is_whitelisted(method):
        # frappe/handler.py is_whitelisted: Guest is refused unless allow_guest.
        # Any other signed-in user may call a whitelisted method. No role check.
        if frappe.session.user == "Guest":
            if method not in frappe.guest_methods:
                throw("Not permitted", PermissionError)
        elif method not in frappe.whitelisted:
            throw("Not permitted", PermissionError)

    def publish_realtime(*args, **kwargs):
        return None

    frappe._ = _
    frappe.whitelist = whitelist
    frappe.throw = throw
    frappe.parse_json = parse_json
    frappe.get_roles = get_roles
    frappe.is_table = is_table
    frappe.get_meta = get_meta
    frappe.get_doc = get_doc
    frappe.has_permission = has_permission
    frappe.get_list = get_list
    frappe.get_all = get_all
    frappe.get_value = get_value
    frappe.call = call
    frappe.get_attr = get_attr
    frappe.publish_realtime = publish_realtime
    frappe._is_whitelisted = is_whitelisted
    frappe._check_parent_permission = check_parent_permission

    utils.cint = cint
    utils.getdate = lambda *args, **kwargs: None
    utils.get_datetime = lambda *args, **kwargs: None
    utils.flt = lambda value=0, *args, **kwargs: float(value or 0)
    share.get_shared = get_shared
    db_query.check_parent_permission = check_parent_permission
    db.get_value = get_value
    db.exists = exists
    db.sql = lambda *args, **kwargs: []
    document_module.Document = Document
    document_module.get_doc = get_doc
    taxes.get_itemised_tax_breakup_data = lambda *args, **kwargs: []

    frappe.model = model
    frappe.utils = utils
    frappe.share = share
    frappe.db = db
    frappe.database = database
    model.document = document_module
    model.db_query = db_query
    database.database = db
    erpnext.controllers = controllers
    controllers.taxes_and_totals = taxes

    sys.modules["frappe"] = frappe
    sys.modules["frappe.model"] = model
    sys.modules["frappe.model.document"] = document_module
    sys.modules["frappe.model.db_query"] = db_query
    sys.modules["frappe.utils"] = utils
    sys.modules["frappe.share"] = share
    sys.modules["frappe.database"] = database
    sys.modules["frappe.database.database"] = db
    sys.modules["erpnext"] = erpnext
    sys.modules["erpnext.controllers"] = controllers
    sys.modules["erpnext.controllers.taxes_and_totals"] = taxes
    return frappe


frappe = _install_frappe_standin()

from posawesome.posawesome.doctype.pos_closing_shift.pos_closing_shift import (  # noqa: E402
    get_cashiers,
)


def invoke_whitelisted(method, user, form):
    """Run the method the way frappe.handler.execute_cmd does for /api/method."""
    frappe.session.user = user
    frappe._is_whitelisted(method)
    payload = dict(form)
    # Direct requests send filters as a form string. ignore_permissions in the
    # request must not become an argument the method can trust.
    return frappe.call(method, **payload)


def revealed_logins(user, filters, page_len=20, txt="", extra=None):
    form = {
        "doctype": "User",
        "txt": txt,
        "searchfield": "name",
        "start": 0,
        "page_len": page_len,
        "filters": filters,
    }
    if extra:
        form.update(extra)
    try:
        result = invoke_whitelisted(get_cashiers, user, form)
    except frappe.PermissionError:
        return []
    return list(result or [])


class TestCashierLookupAuthorization(unittest.TestCase):
    def assertDoesNotReveal(self, user, filters, forbidden, **kwargs):
        revealed = revealed_logins(user, filters, **kwargs)
        leaked = [login_id for login_id in forbidden if login_id in revealed]
        self.assertEqual(
            leaked,
            [],
            "cashier lookup revealed {0} to {1} with filters {2!r}; full result {3!r}".format(
                leaked, user, filters, revealed),
        )

    def test_signed_in_user_without_profile_access_and_empty_filters_learns_nothing(self):
        # Attack step: a signed-in user who is not Accounts User/Manager passes
        # an empty filter set. Both the JSON string from /api/method and the
        # dict produced by search_widget are empty.
        forbidden = [FRONT_CASHIER, BACK_CASHIER]
        self.assertDoesNotReveal(OUTSIDER, None, forbidden)
        self.assertDoesNotReveal(OUTSIDER, {}, forbidden)
        self.assertDoesNotReveal(OUTSIDER, "{}", forbidden)
        self.assertDoesNotReveal(OUTSIDER, "[]", forbidden)

    def test_search_text_and_page_length_do_not_authorize_the_dump(self):
        forbidden = [FRONT_CASHIER, BACK_CASHIER]
        self.assertDoesNotReveal(OUTSIDER, "{}", forbidden, page_len=1, txt="no-such-cashier")

    def test_request_ignore_permissions_flag_does_not_grant_access(self):
        self.assertDoesNotReveal(
            OUTSIDER, "{}", [FRONT_CASHIER, BACK_CASHIER],
            extra={"ignore_permissions": True},
        )

    def test_outsider_cannot_name_a_profile_and_read_its_cashiers(self):
        self.assertDoesNotReveal(
            OUTSIDER, {"parent": BACK_PROFILE}, [FRONT_CASHIER, BACK_CASHIER])
        self.assertDoesNotReveal(
            OUTSIDER, json.dumps({"parent": FRONT_PROFILE}), [FRONT_CASHIER, BACK_CASHIER])
        self.assertDoesNotReveal(
            OUTSIDER, {"user": BACK_CASHIER}, [FRONT_CASHIER, BACK_CASHIER])

    def test_profile_the_caller_cannot_read_is_not_returned_with_one_they_can(self):
        # Viewer is shared on Front Desk only. A doctype-level read check is true
        # because some document is shared; the rows returned must still exclude
        # Back Office. Filters that name both profiles, or that name only the
        # forbidden profile, must not reveal the forbidden login.
        forbidden = [BACK_CASHIER]
        self.assertDoesNotReveal(VIEWER, {"parent": BACK_PROFILE}, forbidden)
        self.assertDoesNotReveal(
            VIEWER,
            {"parent": ["in", [FRONT_PROFILE, BACK_PROFILE]]},
            forbidden,
        )
        self.assertDoesNotReveal(
            VIEWER,
            [["parent", "in", [FRONT_PROFILE, BACK_PROFILE]]],
            forbidden,
        )
        self.assertDoesNotReveal(VIEWER, {"user": ["like", "%"]}, forbidden)
        self.assertDoesNotReveal(VIEWER, None, forbidden)

    def test_caller_who_can_read_a_profile_still_receives_its_cashiers(self):
        revealed = revealed_logins(VIEWER, {"parent": FRONT_PROFILE})
        self.assertIn(FRONT_CASHIER, revealed)
        self.assertNotIn(BACK_CASHIER, revealed)

        revealed = revealed_logins(ACCOUNTS_USER, json.dumps({"parent": BACK_PROFILE}))
        self.assertIn(BACK_CASHIER, revealed)
        self.assertNotIn(FRONT_CASHIER, revealed)

    def test_guest_cannot_call_the_lookup(self):
        with self.assertRaises(frappe.PermissionError):
            invoke_whitelisted(get_cashiers, "Guest", {
                "doctype": "User",
                "txt": "",
                "searchfield": "name",
                "start": 0,
                "page_len": 20,
                "filters": "{}",
            })


if __name__ == "__main__":
    unittest.main()
